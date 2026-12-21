package io.phasetwo.keycloak.magic.web;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.restassured.response.Response;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import lombok.extern.jbosslog.JBossLog;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.EventRepresentation;
import org.keycloak.representations.idm.FederatedIdentityRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.RequiredActionProviderRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.testcontainers.Testcontainers;

/**
 * A passwordless login proves that the person signing in controls the mailbox, so it marks the
 * email verified. Until then, anyone could have put things on the account: self-registration
 * accepts a password for an address the registrant does not control. These tests cover what
 * happens to such leftovers when the email is verified for the first time, through each
 * authenticator that confers "verified", and the "Reset credentials on first email verification"
 * option that turns the cleanup off.
 *
 * <p>The realm has self-registration and "Verify email" on, and the registration form stores the
 * password straight away ({@code always_set_password_on_register_form=true}; the default before
 * Keycloak 26.6).
 */
@JBossLog
@org.testcontainers.junit.jupiter.Testcontainers
public class EmailOwnershipConfirmationTest extends AbstractMagicLinkWithMailhogTest {

  private static final String TEST_REALM = "ownership-test-realm";
  private static final String TEST_CLIENT = "ownership-test-client";
  private static final String REDIRECT_URI = "http://localhost/callback";
  private static final String IDP_ALIAS = "unproven-idp";

  private static final String OWNER_EMAIL = "owner@phasetwo.io";
  private static final String REGISTRANT_PASSWORD = "set-by-the-registrant-1";
  private static final String VERIFIED_EMAIL = "verified@phasetwo.io";
  private static final String VERIFIED_PASSWORD = "known-password-1";

  private static final Pattern ACTION_TOKEN_LINK =
      Pattern.compile("(https?://[^\\s\"<>]+/login-actions/action-token\\?[^\\s\"<>]+)");
  private static final Pattern OTP_CODE = Pattern.compile("Code:\\s*(\\d{6})");
  private static final Pattern FORM_ACTION = Pattern.compile("<form[^>]*\\saction=\"([^\"]+)\"");
  private static final Pattern HIDDEN_KEY =
      Pattern.compile("<input[^>]*name=\"key\"[^>]*value=\"([^\"]+)\"");

  /** The three ways a login in the browser confers "verified", each with its opt-out flow. */
  enum Method {
    MAGIC_LINK("ownership-magic"),
    EMAIL_OTP("ownership-otp"),
    CONTINUATION("ownership-continuation");

    final String flow;

    Method(String flow) {
      this.flow = flow;
    }

    String flowKeepingCredentials() {
      return flow + "-keep";
    }
  }

  @BeforeEach
  public void setupRealmAndClearMail() {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    importRealm("/realms/email-ownership-setup.json");
    storePasswordOnRegistrationForm();
    clearMail();
  }

  // ---------------------------------------------------------------------------
  // 1. an account registered by someone else, with a password
  // ---------------------------------------------------------------------------

  @ParameterizedTest
  @EnumSource(Method.class)
  public void firstVerification_removesWhatWasSetBefore(Method method) throws Exception {
    String userId = registerWithPassword(OWNER_EMAIL, REGISTRANT_PASSWORD);
    linkIdentityProvider(userId);

    useBrowserFlow(method.flow);
    signInAsMailboxOwner(method, OWNER_EMAIL);

    assertTrue(user(userId).toRepresentation().isEmailVerified(), "email must be verified");
    assertEquals(List.of(), credentialTypes(userId), "stored credentials must be removed");
    assertEquals(
        List.of(), user(userId).getFederatedIdentity(), "identity provider links must be removed");

    Response grant = passwordGrant(OWNER_EMAIL, REGISTRANT_PASSWORD);
    assertTrue(grant.statusCode() >= 400, grant::asString);
    assertEquals("invalid_grant", grant.jsonPath().getString("error"));
    assertEquals("Invalid user credentials", grant.jsonPath().getString("error_description"));

    EventRepresentation reset = singleEvent(userId, "REMOVE_CREDENTIAL");
    assertEquals("email_ownership_confirmed", reset.getDetails().get("reason"));
    assertEquals("password", reset.getDetails().get("removed_credential_types"));
    assertEquals(IDP_ALIAS, reset.getDetails().get("removed_identity_providers"));
    assertEquals(OWNER_EMAIL, singleEvent(userId, "VERIFY_EMAIL").getDetails().get("email"));
  }

  // ---------------------------------------------------------------------------
  // 2. a user the extension created itself
  // ---------------------------------------------------------------------------

  @Test
  public void userCreatedByMagicLink_isVerifiedAndNothingElseChanges() throws Exception {
    String email = "newcomer@phasetwo.io";
    useBrowserFlow(Method.MAGIC_LINK.flow);

    // Keycloak asks a user without a name to complete the profile, so the browser stops there
    // instead of at the client; the link has been redeemed by then.
    Page afterLink = followMagicLink(email);
    assertTrue(afterLink.uri.toString().contains("execution=VERIFY_PROFILE"), afterLink::describe);

    String userId = userIdByEmail(email);
    UserRepresentation created = user(userId).toRepresentation();
    assertTrue(created.isEmailVerified(), "email must be verified");
    assertTrue(created.isEnabled());
    assertEquals(List.of(), created.getRequiredActions());
    assertEquals(List.of(), credentialTypes(userId));
    assertEquals(List.of(), events(userId, "REMOVE_CREDENTIAL"), "nothing to reset, no event");
    assertEquals(1, events(userId, "VERIFY_EMAIL").size());
  }

  // ---------------------------------------------------------------------------
  // 3. a user whose email was verified before
  // ---------------------------------------------------------------------------

  @Test
  public void verifiedUser_keepsPasswordAfterMagicLinkSignIn() throws Exception {
    String userId = userIdByEmail(VERIFIED_EMAIL);
    linkIdentityProvider(userId);
    useBrowserFlow(Method.MAGIC_LINK.flow);

    assertNotNull(signInWithMagicLink(VERIFIED_EMAIL));

    assertEquals(List.of("password"), credentialTypes(userId));
    assertEquals(1, user(userId).getFederatedIdentity().size());
    assertEquals(200, passwordGrant(VERIFIED_EMAIL, VERIFIED_PASSWORD).statusCode());
    assertEquals(List.of(), events(userId, "REMOVE_CREDENTIAL"));
  }

  // ---------------------------------------------------------------------------
  // 4. the opt-out
  // ---------------------------------------------------------------------------

  @ParameterizedTest
  @EnumSource(Method.class)
  public void optOut_verifiesAndKeepsWhatWasSetBefore(Method method) throws Exception {
    String userId = registerWithPassword(OWNER_EMAIL, REGISTRANT_PASSWORD);
    linkIdentityProvider(userId);

    useBrowserFlow(method.flowKeepingCredentials());
    signInAsMailboxOwner(method, OWNER_EMAIL);

    assertTrue(user(userId).toRepresentation().isEmailVerified(), "email must be verified");
    assertEquals(List.of("password"), credentialTypes(userId));
    assertEquals(1, user(userId).getFederatedIdentity().size());
    if (method != Method.CONTINUATION) {
      // The continuation helper stops at the approval, so VERIFY_EMAIL is still pending on the user
      // and a password grant would be refused for that reason alone.
      Response grant = passwordGrant(OWNER_EMAIL, REGISTRANT_PASSWORD);
      assertEquals(200, grant.statusCode(), grant::asString);
    }
    assertEquals(List.of(), events(userId, "REMOVE_CREDENTIAL"));
  }

  // ---------------------------------------------------------------------------
  // sessions opened before the verification
  // ---------------------------------------------------------------------------

  @Test
  public void firstVerification_removesSessionsOpenedBefore() throws Exception {
    // An unverified user with a password can only hold a session where "Verify email" was off when
    // it was opened.
    setVerifyEmail(false);
    String userId = createUnverifiedUserWithPassword(OWNER_EMAIL, REGISTRANT_PASSWORD);
    String refreshToken = refreshTokenFromPasswordGrant("openid");
    // With offline_access a password grant leaves an offline session only.
    String offlineToken = refreshTokenFromPasswordGrant("openid offline_access");
    assertEquals(1, user(userId).getUserSessions().size(), "precondition: one online session");
    setVerifyEmail(true);

    useBrowserFlow(Method.MAGIC_LINK.flow);
    String ownerCode = signInWithMagicLink(OWNER_EMAIL);

    assertEquals(400, refresh(refreshToken).statusCode(), "the online session must be gone");
    assertEquals(400, refresh(offlineToken).statusCode(), "the offline session must be gone");
    Response ownerTokens = exchangeCode(ownerCode);
    assertEquals(200, ownerTokens.statusCode(), ownerTokens::asString);
    assertEquals(
        1, user(userId).getUserSessions().size(), "only the owner's new session may be left");
    EventRepresentation reset = singleEvent(userId, "REMOVE_CREDENTIAL");
    assertEquals("1", reset.getDetails().get("removed_user_sessions"));
    assertEquals("1", reset.getDetails().get("removed_offline_sessions"));
  }

  private static String refreshTokenFromPasswordGrant(String scope) {
    Response grant =
        given()
            .baseUri(getAuthUrl())
            .formParam("grant_type", "password")
            .formParam("client_id", TEST_CLIENT)
            .formParam("username", OWNER_EMAIL)
            .formParam("password", REGISTRANT_PASSWORD)
            .formParam("scope", scope)
            .post(tokenPath());
    assertEquals(200, grant.statusCode(), grant::asString);
    return grant.jsonPath().getString("refresh_token");
  }

  private static Response refresh(String refreshToken) {
    return given()
        .baseUri(getAuthUrl())
        .formParam("grant_type", "refresh_token")
        .formParam("client_id", TEST_CLIENT)
        .formParam("refresh_token", refreshToken)
        .post(tokenPath());
  }

  // ---------------------------------------------------------------------------
  // 5. a login that was already in progress
  // ---------------------------------------------------------------------------

  /**
   * A browser login that passed the password check before the reset and is waiting on the
   * verify-email page must not complete afterwards. Keycloak's {@code VerifyEmail} required action
   * lets a waiting session through as soon as the user is verified, and the reset cannot find the
   * session, so {@code StaleLoginGuard} fails it when it continues.
   */
  @Test
  public void loginWaitingOnVerifyEmailPage_isRejectedAfterReset() throws Exception {
    String userId = registerWithPassword(OWNER_EMAIL, REGISTRANT_PASSWORD);
    Waiting waiting = logInAndWaitOnVerifyEmailPage();

    // The mailbox owner signs in by magic link in a separate session, and gets in.
    useBrowserFlow(Method.MAGIC_LINK.flow);
    String ownerCode = signInWithMagicLink(OWNER_EMAIL);
    assertEquals(List.of(), credentialTypes(userId), "the password is gone");
    assertEquals(200, exchangeCode(ownerCode).statusCode(), "the owner must be signed in");

    Page continued = waiting.resume();

    assertNull(continued.code(), "the waiting login must not obtain an authorization code");
    assertNotNull(continued.clientRedirect, continued::describe);
    assertTrue(continued.clientRedirect.contains("error=access_denied"), continued::describe);
    assertEquals(1, user(userId).getUserSessions().size(), "only the owner's session exists");
    assertEquals(
        "authenticated_before_credential_reset",
        singleEvent(userId, "LOGIN_ERROR").getDetails().get("reason"));

    // The rejected login is gone: resuming it once more does not get further either.
    assertNull(waiting.resume().code());
  }

  /**
   * Control for the test above: with the reset turned off nothing is removed, so there is nothing
   * the waiting login could have outlived, and it completes as Keycloak intends.
   */
  @Test
  public void loginWaitingOnVerifyEmailPage_completesWhenNothingWasReset() throws Exception {
    registerWithPassword(OWNER_EMAIL, REGISTRANT_PASSWORD);
    Waiting waiting = logInAndWaitOnVerifyEmailPage();

    useBrowserFlow(Method.MAGIC_LINK.flowKeepingCredentials());
    assertNotNull(signInWithMagicLink(OWNER_EMAIL));

    Page continued = waiting.resume();
    assertNotNull(continued.code(), continued::describe);
  }

  @Test
  public void guardIsRegisteredByTheFirstPasswordlessLogin() throws Exception {
    assertTrue(guardRegistrations().isEmpty(), "precondition: a new realm does not have it");
    useBrowserFlow(Method.MAGIC_LINK.flow);

    assertNotNull(signInWithMagicLink(VERIFIED_EMAIL));

    List<RequiredActionProviderRepresentation> registered = guardRegistrations();
    assertEquals(1, registered.size());
    assertTrue(registered.getFirst().isEnabled());
    assertEquals(0, registered.getFirst().getPriority());
  }

  /** A disabled guard is the realm's off switch: it is not re-enabled and rejects nothing. */
  @Test
  public void disabledGuardIsLeftAlone() throws Exception {
    useBrowserFlow(Method.MAGIC_LINK.flow);
    assertNotNull(signInWithMagicLink(VERIFIED_EMAIL));
    RequiredActionProviderRepresentation guard = guardRegistrations().getFirst();
    guard.setEnabled(false);
    realm().flows().updateRequiredAction(guard.getAlias(), guard);

    registerWithPassword(OWNER_EMAIL, REGISTRANT_PASSWORD);
    Waiting waiting = logInAndWaitOnVerifyEmailPage();
    useBrowserFlow(Method.MAGIC_LINK.flow);
    assertNotNull(signInWithMagicLink(OWNER_EMAIL));

    assertFalse(guardRegistrations().getFirst().isEnabled());
    assertNotNull(waiting.resume().code(), "without the guard the waiting login completes");
  }

  private static List<RequiredActionProviderRepresentation> guardRegistrations() {
    return realm().flows().getRequiredActions().stream()
        .filter(action -> "ext-magic-stale-login-guard".equals(action.getAlias()))
        .collect(Collectors.toList());
  }

  /** A browser that logged in with the password and stopped on the verify-email page. */
  private static final class Waiting {
    final Browser browser;
    final Page verifyEmailPage;

    Waiting(Browser browser, Page verifyEmailPage) {
      this.browser = browser;
      this.verifyEmailPage = verifyEmailPage;
    }

    Page resume() throws Exception {
      return browser.get(verifyEmailPage.uri.toString());
    }
  }

  /**
   * A second session, not the one that registered: logs in with the password and stops on the
   * verify-email page.
   */
  private Waiting logInAndWaitOnVerifyEmailPage() throws Exception {
    useBrowserFlow("browser");
    Browser browser = new Browser();
    Page loginForm = browser.get(authorizationUrl());
    Page verifyEmailPage =
        browser.submit(loginForm, Map.of("username", OWNER_EMAIL, "password", REGISTRANT_PASSWORD));
    assertEquals(200, verifyEmailPage.status, verifyEmailPage::describe);
    assertTrue(
        verifyEmailPage.uri.toString().contains("execution=VERIFY_EMAIL"),
        () -> "expected to stop on the verify-email page: " + verifyEmailPage.describe());
    clearMail();
    return new Waiting(browser, verifyEmailPage);
  }

  // ---------------------------------------------------------------------------
  // the flows, as a browser
  // ---------------------------------------------------------------------------

  /**
   * Self-registers with a password and returns the id of the unverified user. The browser flow is
   * left on the built-in one.
   */
  private String registerWithPassword(String email, String password) throws Exception {
    useBrowserFlow("browser");
    Browser registrant = new Browser();
    Page form =
        registrant.get(
            base()
                + "realms/"
                + TEST_REALM
                + "/protocol/openid-connect/registrations?"
                + authorizationQuery());
    Page verifyEmailPage =
        registrant.submit(
            form,
            Map.of(
                "email", email,
                "password", password,
                "password-confirm", password,
                "firstName", "Not",
                "lastName", "TheOwner"));
    assertEquals(200, verifyEmailPage.status, verifyEmailPage::describe);

    String userId = userIdByEmail(email);
    assertFalse(user(userId).toRepresentation().isEmailVerified(), "precondition: unverified");
    assertEquals(
        List.of("password"),
        credentialTypes(userId),
        "precondition: the registration form must have stored the password");
    // The verification email Keycloak sent to the owner is not what these tests follow.
    clearMail();
    return userId;
  }

  private void signInAsMailboxOwner(Method method, String email) throws Exception {
    switch (method) {
      case MAGIC_LINK -> assertNotNull(signInWithMagicLink(email), "owner must be signed in");
      case EMAIL_OTP -> assertNotNull(signInWithEmailOtp(email), "owner must be signed in");
      case CONTINUATION -> approveContinuationLink(email);
    }
  }

  /** Returns the authorization code the owner's browser ends up with. */
  private String signInWithMagicLink(String email) throws Exception {
    Page done = followMagicLink(email);
    assertNotNull(done.code(), () -> "the magic link must sign the owner in: " + done.describe());
    return done.code();
  }

  /** Requests a magic link for the address and follows it in the same browser. */
  private Page followMagicLink(String email) throws Exception {
    Browser owner = new Browser();
    Page usernameForm = owner.get(authorizationUrl());
    Page linkSent = owner.submit(usernameForm, Map.of("username", email));
    assertEquals(200, linkSent.status, linkSent::describe);
    return owner.get(waitForMail(email, ACTION_TOKEN_LINK));
  }

  /** Returns the authorization code the owner's browser ends up with. */
  private String signInWithEmailOtp(String email) throws Exception {
    Browser owner = new Browser();
    Page usernameForm = owner.get(authorizationUrl());
    Page otpForm = owner.submit(usernameForm, Map.of("username", email));
    assertEquals(200, otpForm.status, otpForm::describe);

    Page done = owner.submit(otpForm, Map.of("otp", waitForMail(email, OTP_CODE)));
    assertNotNull(done.code(), () -> "the code must sign the owner in: " + done.describe());
    return done.code();
  }

  /**
   * Starts a continuation login in one browser and approves the emailed link in another. The
   * approval is what verifies the email; the waiting tab is not followed any further.
   */
  private void approveContinuationLink(String email) throws Exception {
    Browser waitingTab = new Browser();
    Page usernameForm = waitingTab.get(authorizationUrl());
    Page linkSent = waitingTab.submit(usernameForm, Map.of("username", email));
    assertEquals(200, linkSent.status, linkSent::describe);

    Browser otherDevice = new Browser();
    Page approval = otherDevice.get(waitForMail(email, ACTION_TOKEN_LINK));
    Matcher key = HIDDEN_KEY.matcher(approval.body);
    assertTrue(key.find(), () -> "approval page expected: " + approval.describe());
    Page confirmed = otherDevice.submit(approval, Map.of("key", key.group(1)));
    assertEquals(200, confirmed.status, confirmed::describe);
  }

  /**
   * A browser reduced to a cookie jar, redirects and form posts. The jar is kept by hand: Keycloak
   * marks its cookies {@code Secure} on localhost, which a browser sends back over plain HTTP to
   * localhost and {@link java.net.CookieManager} does not. All requests of a test go to one realm,
   * so cookie paths are not evaluated.
   */
  private static final class Browser {
    private final Map<String, String> cookies = new LinkedHashMap<>();
    private final HttpClient http =
        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    Page get(String url) throws Exception {
      return follow(HttpRequest.newBuilder(URI.create(url)).GET());
    }

    Page submit(Page page, Map<String, String> fields) throws Exception {
      String body =
          fields.entrySet().stream()
              .map(e -> enc(e.getKey()) + "=" + enc(e.getValue()))
              .collect(Collectors.joining("&"));
      return follow(
          HttpRequest.newBuilder(URI.create(page.formAction()))
              .header("Content-Type", "application/x-www-form-urlencoded")
              .POST(HttpRequest.BodyPublishers.ofString(body)));
    }

    /** Follows redirects inside Keycloak and stops at the redirect back to the client. */
    private Page follow(HttpRequest.Builder next) throws Exception {
      for (int hop = 0; hop < 10; hop++) {
        if (!cookies.isEmpty()) {
          next.header(
              "Cookie",
              cookies.entrySet().stream()
                  .map(cookie -> cookie.getKey() + "=" + cookie.getValue())
                  .collect(Collectors.joining("; ")));
        }
        HttpResponse<String> response = http.send(next.build(), BodyHandlers.ofString());
        remember(response);
        String location = response.headers().firstValue("Location").orElse(null);
        if (response.statusCode() / 100 != 3 || location == null) {
          return new Page(response.statusCode(), response.uri(), response.body(), null);
        }
        if (location.startsWith(REDIRECT_URI)) {
          return new Page(response.statusCode(), response.uri(), response.body(), location);
        }
        next = HttpRequest.newBuilder(response.uri().resolve(location)).GET();
      }
      throw new AssertionError("too many redirects");
    }

    private void remember(HttpResponse<?> response) {
      for (String header : response.headers().allValues("Set-Cookie")) {
        String[] parts = header.split(";");
        int equals = parts[0].indexOf('=');
        String name = parts[0].substring(0, equals).trim();
        String value = parts[0].substring(equals + 1).trim();
        boolean expired =
            value.isEmpty()
                || Arrays.stream(parts)
                    .map(part -> part.trim().toLowerCase(Locale.ROOT))
                    .anyMatch(
                        part ->
                            part.equals("max-age=0")
                                || part.startsWith("expires=thu, 01 jan 1970"));
        if (expired) {
          cookies.remove(name);
        } else {
          cookies.put(name, value);
        }
      }
    }
  }

  /** Where a browser stopped: a page of Keycloak, or the redirect back to the client. */
  private static final class Page {
    final int status;
    final URI uri;
    final String body;
    final String clientRedirect;

    Page(int status, URI uri, String body, String clientRedirect) {
      this.status = status;
      this.uri = uri;
      this.body = body;
      this.clientRedirect = clientRedirect;
    }

    String formAction() {
      Matcher m = FORM_ACTION.matcher(body);
      assertTrue(m.find(), () -> "a form was expected: " + describe());
      return m.group(1).replace("&amp;", "&");
    }

    /** The authorization code, or {@code null} if the browser was not sent back with one. */
    String code() {
      if (clientRedirect == null) {
        return null;
      }
      Matcher m = Pattern.compile("[?&]code=([^&]+)").matcher(clientRedirect);
      return m.find() ? URLDecoder.decode(m.group(1), StandardCharsets.UTF_8) : null;
    }

    String describe() {
      if (clientRedirect != null) {
        return "redirect to the client: " + clientRedirect.replaceAll("code=[^&]+", "code=…");
      }
      Matcher title = Pattern.compile("<title>([^<]*)</title>").matcher(body);
      Matcher error =
          Pattern.compile("(?s)id=\"(?:kc-error-message|input-error[^\"]*)\"[^>]*>(.{0,300})")
              .matcher(body);
      return "status "
          + status
          + " at "
          + uri.getPath()
          + "?"
          + String.valueOf(uri.getQuery()).replaceAll("(session_code|key)=[^&]+", "$1=…")
          + (title.find() ? ", title '" + title.group(1).trim() + "'" : "")
          + (error.find() ? ", error '" + error.group(1).replaceAll("\\s+", " ").trim() + "'" : "");
    }
  }

  // ---------------------------------------------------------------------------
  // realm and user helpers
  // ---------------------------------------------------------------------------

  private static RealmResource realm() {
    return keycloak.realm(TEST_REALM);
  }

  private static UserResource user(String userId) {
    return realm().users().get(userId);
  }

  private static String userIdByEmail(String email) {
    List<UserRepresentation> found = realm().users().searchByEmail(email, true);
    assertEquals(1, found.size(), "expected exactly one user with email " + email);
    return found.getFirst().getId();
  }

  private static List<String> credentialTypes(String userId) {
    return user(userId).credentials().stream()
        .map(CredentialRepresentation::getType)
        .sorted()
        .collect(Collectors.toList());
  }

  private static List<EventRepresentation> events(String userId, String type) {
    return realm().getEvents().stream()
        .filter(e -> type.equals(e.getType()) && userId.equals(e.getUserId()))
        .collect(Collectors.toList());
  }

  private static EventRepresentation singleEvent(String userId, String type) {
    List<EventRepresentation> found = events(userId, type);
    assertEquals(1, found.size(), "expected exactly one " + type + " event");
    return found.getFirst();
  }

  /** Stands for an account somebody linked to their own identity at an identity provider. */
  private static void linkIdentityProvider(String userId) {
    FederatedIdentityRepresentation link = new FederatedIdentityRepresentation();
    link.setIdentityProvider(IDP_ALIAS);
    link.setUserId("someone-at-the-idp");
    link.setUserName("someone");
    try (var response = user(userId).addFederatedIdentity(IDP_ALIAS, link)) {
      assertEquals(204, response.getStatus());
    }
  }

  private static String createUnverifiedUserWithPassword(String email, String password) {
    CredentialRepresentation credential = new CredentialRepresentation();
    credential.setType(CredentialRepresentation.PASSWORD);
    credential.setValue(password);
    credential.setTemporary(false);
    UserRepresentation user = new UserRepresentation();
    user.setUsername(email);
    user.setEmail(email);
    user.setFirstName("Not");
    user.setLastName("Verified");
    user.setEnabled(true);
    user.setEmailVerified(false);
    user.setCredentials(List.of(credential));
    try (var response = realm().users().create(user)) {
      assertEquals(201, response.getStatus());
    }
    return userIdByEmail(email);
  }

  private static void useBrowserFlow(String alias) {
    RealmRepresentation rep = realm().toRepresentation();
    rep.setBrowserFlow(alias);
    realm().update(rep);
  }

  private static void setVerifyEmail(boolean verifyEmail) {
    RealmRepresentation rep = realm().toRepresentation();
    rep.setVerifyEmail(verifyEmail);
    realm().update(rep);
  }

  /**
   * Since Keycloak 26.6 the registration form defers the password until the email is verified. This
   * option restores the earlier behaviour of storing it immediately.
   */
  private static void storePasswordOnRegistrationForm() {
    String executionId =
        realm().flows().getExecutions("registration").stream()
            .filter(e -> "registration-password-action".equals(e.getProviderId()))
            .findFirst()
            .orElseThrow()
            .getId();
    AuthenticatorConfigRepresentation config = new AuthenticatorConfigRepresentation();
    config.setAlias("registration-password-config");
    config.setConfig(Map.of("always_set_password_on_register_form", "true"));
    try (var response = realm().flows().newExecutionConfig(executionId, config)) {
      assertEquals(201, response.getStatus());
    }
  }

  private static Response passwordGrant(String username, String password) {
    return given()
        .baseUri(getAuthUrl())
        .formParam("grant_type", "password")
        .formParam("client_id", TEST_CLIENT)
        .formParam("username", username)
        .formParam("password", password)
        .formParam("scope", "openid")
        .post(tokenPath());
  }

  private static Response exchangeCode(String code) {
    return given()
        .baseUri(getAuthUrl())
        .formParam("grant_type", "authorization_code")
        .formParam("client_id", TEST_CLIENT)
        .formParam("redirect_uri", REDIRECT_URI)
        .formParam("code", code)
        .post(tokenPath());
  }

  private static String tokenPath() {
    return "realms/" + TEST_REALM + "/protocol/openid-connect/token";
  }

  private static String authorizationUrl() {
    return base()
        + "realms/"
        + TEST_REALM
        + "/protocol/openid-connect/auth?"
        + authorizationQuery();
  }

  private static String authorizationQuery() {
    return "client_id="
        + TEST_CLIENT
        + "&redirect_uri="
        + enc(REDIRECT_URI)
        + "&response_type=code&scope=openid";
  }

  private static String base() {
    String base = getAuthUrl();
    return base.endsWith("/") ? base : base + "/";
  }

  private static String enc(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8);
  }

  // ---------------------------------------------------------------------------
  // mail
  // ---------------------------------------------------------------------------

  private static String mailhogUrl() {
    return "http://localhost:" + mailHog.getMappedPort(8025);
  }

  private static void clearMail() {
    given().baseUri(mailhogUrl()).delete("/api/v1/messages").then().statusCode(200);
  }

  /** Waits for a mail to the address whose body matches, and returns the pattern's first group. */
  private static String waitForMail(String to, Pattern pattern) throws Exception {
    for (int i = 0; i < 40; i++) {
      List<String> bodies =
          given()
              .baseUri(mailhogUrl())
              .queryParam("kind", "to")
              .queryParam("query", to)
              .get("/api/v2/search")
              .jsonPath()
              .getList("items.Content.Body", String.class);
      for (String body : bodies) {
        // undo quoted-printable: soft line breaks and the escaped '='
        Matcher m = pattern.matcher(body.replaceAll("=\\r?\\n", "").replace("=3D", "="));
        if (m.find()) {
          return m.group(1).replace("&amp;", "&");
        }
      }
      Thread.sleep(250);
    }
    throw new AssertionError("no mail to " + to + " matching " + pattern);
  }
}
