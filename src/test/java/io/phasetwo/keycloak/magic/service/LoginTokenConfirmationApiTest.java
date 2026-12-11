package io.phasetwo.keycloak.magic.service;

import static io.phasetwo.keycloak.magic.service.LoginFlowBrowser.REDIRECT_URI;
import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.magic.Helpers;
import io.phasetwo.keycloak.magic.LoginTokenLifetimeLimitServer;
import io.phasetwo.keycloak.magic.representation.LoginTokenRequest;
import io.phasetwo.keycloak.magic.service.LoginFlowBrowser.Browser;
import io.phasetwo.keycloak.magic.service.LoginFlowBrowser.Step;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.testcontainers.Testcontainers;

/**
 * The settings that take decisions about a Login Token away from whoever issued or forwarded it:
 * the verifier's execution options <b>Confirm before login</b> and <b>Always confirm user
 * switch</b>, and the server's upper bound for {@code expiration_seconds}.
 *
 * <p>The realm's browser flow has {@code login-token-verifier} before {@code auth-cookie} and two
 * users. Each test drives the flow over plain HTTP with a cookie jar of its own, which stands for
 * one browser.
 */
@ExtendWith(LoginTokenLifetimeLimitServer.class)
class LoginTokenConfirmationApiTest extends AbstractMagicLinkTest {

  private static final String REALM_SETUP = "/realms/magic-link-v2-user-switch-test-setup.json";
  private static final String TEST_REALM = "test-realm-v2-user-switch";
  private static final String TEST_CLIENT = "v2-user-switch-client";
  private static final String BROWSER_FLOW = "magic-link-v2-user-switch-flow";
  private static final String USER_A = "usera@phasetwo.io";
  private static final String USER_B = "userb@phasetwo.io";

  private static final String CONFIRM_LOGIN = "ext-login-token-confirm-login";
  private static final String ALWAYS_CONFIRM_USER_SWITCH =
      "ext-login-token-always-confirm-user-switch";

  private static final String CONFIRM_FORM = "kc-login-token-confirm-form";
  private static final String USER_SWITCH_FORM = "kc-user-switch-form";

  // --- "Confirm before login" -----------------------------------------------------------------

  @Test
  void withoutTheOption_aTokenIsRedeemedWithoutAnyPage() throws Exception {
    setUpRealm(Map.of());

    Step step = new Browser().open(link(token(USER_B, 1, false)));

    assertNotNull(step.code(), "a valid token must lead straight to the client: " + step);
  }

  @Test
  void confirmBeforeLogin_showsTheAccountAndSignsInOnlyOnContinue() throws Exception {
    setUpRealm(Map.of(CONFIRM_LOGIN, "true"));
    Browser browser = new Browser();

    Step page = browser.open(link(token(USER_B, 1, false)));

    assertTrue(page.shows(CONFIRM_FORM), "the confirmation page must be shown: " + page);
    assertTrue(page.names(USER_B), "the page must name the account being signed in to: " + page);
    assertFalse(browser.isSignedIn(), "no session may exist before the user agreed");

    Step done = browser.submit(page, CONFIRM_FORM, "continue");

    assertNotNull(done.code(), "continuing must complete the login: " + done);
    assertEquals(USER_B, emailOf(done.code()));
  }

  @Test
  void confirmBeforeLogin_cancelReturnsAccessDeniedAndLeavesTheTokenUnused() throws Exception {
    setUpRealm(Map.of(CONFIRM_LOGIN, "true"));
    String link = link(token(USER_B, 1, false)) + "&state=st4te";
    Browser browser = new Browser();

    Step cancelled = browser.submit(browser.open(link), CONFIRM_FORM, "cancel");

    assertNull(cancelled.code(), "cancelling must not sign anybody in: " + cancelled);
    assertTrue(
        cancelled.location != null
            && cancelled.location.startsWith(REDIRECT_URI)
            && cancelled.location.contains("error=access_denied")
            && cancelled.location.contains("state=st4te"),
        "the client must be told that access was denied: " + cancelled);
    assertFalse(browser.isSignedIn());

    // The single use was not spent: the recipient can still use the link.
    Browser recipient = new Browser();
    Step done = recipient.submit(recipient.open(link), CONFIRM_FORM, "continue");
    assertNotNull(done.code(), "a declined token must still be redeemable: " + done);
  }

  @Test
  void confirmBeforeLogin_fetchingTheLinkDoesNotUseUpASingleUseToken() throws Exception {
    setUpRealm(Map.of(CONFIRM_LOGIN, "true"));
    String link = link(token(USER_B, 1, false));

    // A mail scanner or link preview: fetches the link, never submits the form.
    for (int i = 0; i < 3; i++) {
      assertTrue(new Browser().open(link).shows(CONFIRM_FORM));
    }

    Browser recipient = new Browser();
    Step done = recipient.submit(recipient.open(link), CONFIRM_FORM, "continue");
    assertNotNull(done.code(), "the recipient must still be able to sign in: " + done);

    // And the limit still holds once the token was really redeemed. Uses are only looked at when
    // the token is redeemed, so the page still appears; continuing must not sign anybody in.
    Browser late = new Browser();
    Step again = late.open(link);
    if (again.shows(CONFIRM_FORM)) {
      again = late.submit(again, CONFIRM_FORM, "continue");
    }
    assertNull(again.code(), "a used-up token must not sign anybody in: " + again);
    assertFalse(late.isSignedIn());
  }

  @Test
  void confirmBeforeLogin_anotherUsersSessionIsNotEndedBeforeTheUserAgreed() throws Exception {
    setUpRealm(Map.of(CONFIRM_LOGIN, "true"));
    Browser browser = new Browser();
    Step asA =
        browser.submit(browser.open(link(token(USER_A, 0, false))), CONFIRM_FORM, "continue");
    assertEquals(USER_A, emailOf(asA.code()));

    // The token itself does not ask for the user-switch confirmation.
    Step page = browser.open(link(token(USER_B, 1, false)));

    assertTrue(page.shows(USER_SWITCH_FORM), "the user switch must be confirmed: " + page);
    assertTrue(browser.isSignedIn(), "user A's session must still be there");

    Step afterLogout = browser.submit(page, USER_SWITCH_FORM, "logout");
    assertTrue(
        afterLogout.shows(CONFIRM_FORM),
        "after the sign-out the login as user B is still to be confirmed: " + afterLogout);

    Step done = browser.submit(afterLogout, CONFIRM_FORM, "continue");
    assertEquals(USER_B, emailOf(done.code()));
  }

  // --- "Always confirm user switch" -----------------------------------------------------------

  @Test
  void withoutTheOption_theTokenDecidesAndAnotherUsersSessionIsReplacedSilently() throws Exception {
    setUpRealm(Map.of());
    Browser browser = new Browser();
    assertEquals(USER_A, emailOf(browser.open(link(token(USER_A, 0, false))).code()));

    Step done = browser.open(link(token(USER_B, 1, false)));

    assertEquals(USER_B, emailOf(done.code()), "no page is expected: " + done);
  }

  @Test
  void alwaysConfirmUserSwitch_asksEvenIfTheTokenDoesNot() throws Exception {
    setUpRealm(Map.of(ALWAYS_CONFIRM_USER_SWITCH, "true"));
    Browser browser = new Browser();
    assertEquals(USER_A, emailOf(browser.open(link(token(USER_A, 0, false))).code()));

    Step page = browser.open(link(token(USER_B, 1, false)));

    assertTrue(page.shows(USER_SWITCH_FORM), "the confirmation must be shown: " + page);
    assertTrue(page.names(USER_A) && page.names(USER_B), "both accounts must be named: " + page);

    Step done = browser.submit(page, USER_SWITCH_FORM, "logout");
    assertEquals(USER_B, emailOf(done.code()));
  }

  @Test
  void alwaysConfirmUserSwitch_cancelKeepsTheSessionOfTheUserWhoWasSignedIn() throws Exception {
    setUpRealm(Map.of(ALWAYS_CONFIRM_USER_SWITCH, "true"));
    Browser browser = new Browser();
    assertEquals(USER_A, emailOf(browser.open(link(token(USER_A, 0, false))).code()));

    Step cancelled =
        browser.submit(browser.open(link(token(USER_B, 1, false))), USER_SWITCH_FORM, "cancel");

    assertNull(cancelled.code());
    assertTrue(
        cancelled.location != null && cancelled.location.contains("error=access_denied"),
        "the client must be told that access was denied: " + cancelled);
    assertTrue(browser.isSignedIn(), "user A must still be signed in");
  }

  @Test
  void alwaysConfirmUserSwitch_doesNotAskWhenNobodyElseIsSignedIn() throws Exception {
    setUpRealm(Map.of(ALWAYS_CONFIRM_USER_SWITCH, "true"));

    Step done = new Browser().open(link(token(USER_B, 1, false)));

    assertEquals(USER_B, emailOf(done.code()), "no page is expected: " + done);
  }

  // --- Upper bound for expiration_seconds -----------------------------------------------------

  @Test
  void aLifetimeAboveTheServersLimitIsRejected() throws Exception {
    setUpRealm(Map.of());
    int limit = LoginTokenLifetimeLimitServer.MAX_EXPIRATION_SECONDS;

    LoginTokenRequest tooLong = request(USER_B, 1, false);
    tooLong.setExpirationSeconds(limit + 1);
    postLoginToken(tooLong)
        .then()
        .statusCode(400)
        .body(containsString("expiration_seconds must not exceed " + limit));

    LoginTokenRequest atTheLimit = request(USER_B, 1, false);
    atTheLimit.setExpirationSeconds(limit);
    postLoginToken(atTheLimit).then().statusCode(200);

    // A request that names no lifetime gets the default and is not affected.
    postLoginToken(request(USER_B, 1, false)).then().statusCode(200);
  }

  // --- Arranging ------------------------------------------------------------------------------

  /** Imports the realm and sets the given options on its {@code login-token-verifier} step. */
  private void setUpRealm(Map<String, String> verifierOptions) {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    importRealm(REALM_SETUP);
    if (verifierOptions.isEmpty()) {
      return;
    }
    AuthenticationManagementResource flows = keycloak.realm(TEST_REALM).flows();
    AuthenticationExecutionInfoRepresentation verifier =
        flows.getExecutions(BROWSER_FLOW).stream()
            .filter(execution -> "login-token-verifier".equals(execution.getProviderId()))
            .findFirst()
            .orElseThrow();
    AuthenticatorConfigRepresentation config = new AuthenticatorConfigRepresentation();
    config.setAlias("login-token-verifier-options");
    config.setConfig(verifierOptions);
    try (var response = flows.newExecutionConfig(verifier.getId(), config)) {
      assertEquals(201, response.getStatus(), "the execution config must be created");
    }
  }

  private static LoginTokenRequest request(String email, int maxUses, boolean confirmUserSwitch) {
    LoginTokenRequest req = new LoginTokenRequest();
    req.setEmail(email);
    req.setClientId(TEST_CLIENT);
    req.setMaxUses(maxUses);
    req.setConfirmUserSwitch(confirmUserSwitch);
    return req;
  }

  private io.restassured.response.Response postLoginToken(LoginTokenRequest req) throws Exception {
    return given()
        .baseUri(getAuthUrl())
        .auth()
        .oauth2(keycloak.tokenManager().getAccessTokenString())
        .contentType("application/json")
        .body(Helpers.toJsonString(req))
        .post("realms/" + TEST_REALM + "/login-token");
  }

  /** Issues a token and returns its {@code login_hint}. */
  private String token(String email, int maxUses, boolean confirmUserSwitch) throws Exception {
    return postLoginToken(request(email, maxUses, confirmUserSwitch))
        .then()
        .statusCode(200)
        .extract()
        .jsonPath()
        .getString("login_hint");
  }

  /** The authorization URL a caller would send out for the token. */
  private static String link(String loginHint) {
    String base = getAuthUrl().endsWith("/") ? getAuthUrl() : getAuthUrl() + "/";
    return base
        + "realms/"
        + TEST_REALM
        + "/protocol/openid-connect/auth?client_id="
        + TEST_CLIENT
        + "&response_type=code&scope=openid&login_hint="
        + URLEncoder.encode(loginHint, StandardCharsets.UTF_8)
        + "&redirect_uri="
        + URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8);
  }

  /**
   * Exchanges the authorization code and returns the e-mail of the user it was issued for. The
   * user is looked up by the token's subject, so the test does not depend on which claims the
   * client's scopes put into the ID token.
   */
  private static String emailOf(String code) throws Exception {
    assertNotNull(code, "an authorization code is required");
    String idToken =
        given()
            .baseUri(getAuthUrl())
            .contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "authorization_code")
            .formParam("client_id", TEST_CLIENT)
            .formParam("code", code)
            .formParam("redirect_uri", REDIRECT_URI)
            .post("realms/" + TEST_REALM + "/protocol/openid-connect/token")
            .then()
            .statusCode(200)
            .extract()
            .jsonPath()
            .getString("id_token");
    Map<String, Object> claims = AbstractLoginTokenApiTest.decodeJwtPayload(idToken);
    Object subject = claims.get("sub");
    if (subject == null) {
      return String.valueOf(claims.get("email"));
    }
    return keycloak.realm(TEST_REALM).users().get(subject.toString()).toRepresentation().getEmail();
  }
}
