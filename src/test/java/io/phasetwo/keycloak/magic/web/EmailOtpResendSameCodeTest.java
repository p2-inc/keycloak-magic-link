package io.phasetwo.keycloak.magic.web;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

import io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator;
import io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticatorFactory;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import lombok.extern.jbosslog.JBossLog;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.admin.client.resource.AuthenticationManagementResource;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.testcontainers.Testcontainers;

/**
 * "Resend" on the Email OTP form, with the "Resend the same code" option ({@code
 * ext-magic-otp-resend-same-code}) off and on: which code each email carries, and which of them
 * signs the user in.
 */
@JBossLog
@org.testcontainers.junit.jupiter.Testcontainers
public class EmailOtpResendSameCodeTest extends AbstractMagicLinkWithMailhogTest {

  private static final String TEST_REALM = "email-otp-realm";
  private static final String OTP_FLOW = "Email OTP forms";
  private static final String TEST_USER = "testuser@phasetwo.io";

  private static final String USERNAME_FORM = "kc-form-login";
  private static final String OTP_FORM = "kc-otp-login-form";
  private static final Pattern CODE_IN_EMAIL = Pattern.compile("Code:\\s*(\\d{6})");

  @BeforeEach
  public void setupRealmAndClearMail() {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    importRealm("/realms/email-otp-basic-setup.json");
    // The resend limits are not the subject here: no waiting between resends.
    setOtpConfig(EmailOtpAuthenticator.RESEND_COOLDOWN_CONFIG_PROPERTY, "0");
    given().baseUri(mailhogUrl()).delete("/api/v1/messages").then().statusCode(200);
  }

  /** The behaviour before the option existed, and still the default. */
  @Test
  public void byDefault_resendSendsANewCode_andTheEarlierCodeIsRefused() throws Exception {
    Browser browser = new Browser();
    Page otpForm = browser.signInUpToOtpForm();
    String firstCode = waitForEmailedCodes(1).getFirst();

    otpForm = browser.submit(otpForm, OTP_FORM, Map.of("resend", "Resend"));
    List<String> codes = new ArrayList<>(waitForEmailedCodes(2));
    assertTrue(codes.remove(firstCode), "the first email should still be in the mailbox");
    String secondCode = codes.getFirst();
    // One in a million: the new code happens to be the old one, and nothing can be told apart.
    assumeFalse(firstCode.equals(secondCode));

    otpForm = browser.submit(otpForm, OTP_FORM, Map.of("otp", firstCode));
    assertTrue(otpForm.shows(OTP_FORM), "the first code should be refused, got: " + otpForm);
    assertTrue(otpForm.body.contains("Invalid access code"), "error expected, got: " + otpForm);

    Page end = browser.submit(otpForm, OTP_FORM, Map.of("otp", secondCode));
    assertTrue(end.isSignedIn(), "the second code should sign the user in, got: " + end);
  }

  @Test
  public void resendSameCode_everyEmailCarriesTheSameCode_andItSignsIn() throws Exception {
    setResendSameCode(true);

    Browser browser = new Browser();
    Page otpForm = browser.signInUpToOtpForm();
    String firstCode = waitForEmailedCodes(1).getFirst();

    otpForm = browser.submit(otpForm, OTP_FORM, Map.of("resend", "Resend"));
    otpForm = browser.submit(otpForm, OTP_FORM, Map.of("resend", "Resend"));
    assertTrue(otpForm.shows(OTP_FORM), "the code form should be shown again, got: " + otpForm);
    assertEquals(
        List.of(firstCode, firstCode, firstCode),
        waitForEmailedCodes(3),
        "each resend should send one more email with the code of the first");

    Page end = browser.submit(otpForm, OTP_FORM, Map.of("otp", firstCode));
    assertTrue(end.isSignedIn(), "the code of the first email should sign in, got: " + end);
  }

  /**
   * The realm has no brute force detection, so the authenticator's own cap on wrong guesses per
   * code applies (default {@value EmailOtpAuthenticator#DEFAULT_MAX_OTP_ATTEMPTS}). Resending the
   * same code must not hand out a new run of guesses against it.
   */
  @Test
  public void resendSameCode_doesNotResetTheWrongGuesses() throws Exception {
    setResendSameCode(true);

    Browser browser = new Browser();
    Page otpForm = browser.signInUpToOtpForm();
    String code = waitForEmailedCodes(1).getFirst();
    String wrongCode = code.equals("000000") ? "111111" : "000000";

    for (int guess = 1; guess < EmailOtpAuthenticator.DEFAULT_MAX_OTP_ATTEMPTS; guess++) {
      otpForm = browser.submit(otpForm, OTP_FORM, Map.of("otp", wrongCode));
      otpForm = browser.submit(otpForm, OTP_FORM, Map.of("resend", "Resend"));
    }
    assertTrue(otpForm.shows(OTP_FORM), "the code form should still be shown, got: " + otpForm);

    // The last guess of the run, although a resend came after each of the earlier ones.
    Page burned = browser.submit(otpForm, OTP_FORM, Map.of("otp", wrongCode));
    assertTrue(
        burned.body.contains("Too many incorrect access codes"),
        "the run of wrong guesses should have ended the sign-in, got: " + burned);

    Page end = browser.submit(otpForm, OTP_FORM, Map.of("otp", code));
    assertFalse(end.isSignedIn(), "the burned code must not sign in, got: " + end);
  }

  @Test
  public void resendSameCode_aNewSignInGetsItsOwnCode() throws Exception {
    setResendSameCode(true);

    Browser first = new Browser();
    Page firstForm = first.signInUpToOtpForm();
    String firstCode = waitForEmailedCodes(1).getFirst();

    Browser second = new Browser();
    Page secondForm = second.signInUpToOtpForm();
    List<String> codes = new ArrayList<>(waitForEmailedCodes(2));
    codes.remove(firstCode);
    assumeFalse(codes.isEmpty()); // one in a million, as above
    String secondCode = codes.getFirst();

    Page refused = second.submit(secondForm, OTP_FORM, Map.of("otp", firstCode));
    assertTrue(
        refused.shows(OTP_FORM), "another sign-in's code should be refused, got: " + refused);

    assertTrue(second.submit(refused, OTP_FORM, Map.of("otp", secondCode)).isSignedIn());
    assertTrue(first.submit(firstForm, OTP_FORM, Map.of("otp", firstCode)).isSignedIn());
  }

  /**
   * A user locked out by the realm's brute force detection is not emailed on "Resend", with the
   * option on as with it off.
   */
  @Test
  public void resendSameCode_sendsNothingWhileTheUserIsLockedOut() throws Exception {
    setResendSameCode(true);
    RealmRepresentation realm = keycloak.realm(TEST_REALM).toRepresentation();
    realm.setBruteForceProtected(true);
    realm.setFailureFactor(2);
    keycloak.realm(TEST_REALM).update(realm);

    Browser browser = new Browser();
    Page otpForm = browser.signInUpToOtpForm();
    String code = waitForEmailedCodes(1).getFirst();
    String wrongCode = code.equals("000000") ? "111111" : "000000";
    otpForm = browser.submit(otpForm, OTP_FORM, Map.of("otp", wrongCode));
    otpForm = browser.submit(otpForm, OTP_FORM, Map.of("otp", wrongCode));
    String userId = keycloak.realm(TEST_REALM).users().search(TEST_USER, true).getFirst().getId();
    assertEquals(
        "true",
        String.valueOf(
            keycloak
                .realm(TEST_REALM)
                .attackDetection()
                .bruteForceUserStatus(userId)
                .get("disabled")),
        "the wrong codes should have locked the user out");

    otpForm = browser.submit(otpForm, OTP_FORM, Map.of("resend", "Resend"));
    assertTrue(otpForm.shows(OTP_FORM), "the code form should be shown again, got: " + otpForm);

    Thread.sleep(2000); // settle time before asserting that nothing more was sent
    waitForEmailedCodes(1);
  }

  // ---------------------------------------------------------------------------
  // helpers
  // ---------------------------------------------------------------------------

  private static void setResendSameCode(boolean on) {
    setOtpConfig(EmailOtpAuthenticator.RESEND_SAME_CODE_CONFIG_PROPERTY, String.valueOf(on));
  }

  private static void setOtpConfig(String property, String value) {
    AuthenticationManagementResource flows = keycloak.realm(TEST_REALM).flows();
    String configId =
        flows.getExecutions(OTP_FLOW).stream()
            .filter(e -> EmailOtpAuthenticatorFactory.PROVIDER_ID.equals(e.getProviderId()))
            .findFirst()
            .orElseThrow()
            .getAuthenticationConfig();
    AuthenticatorConfigRepresentation config = flows.getAuthenticatorConfig(configId);
    config.getConfig().put(property, value);
    flows.updateAuthenticatorConfig(configId, config);
  }

  private static String base() {
    String base = getAuthUrl();
    return base.endsWith("/") ? base : base + "/";
  }

  private static String accountUrl() {
    return base() + "realms/" + TEST_REALM + "/account";
  }

  private static String mailhogUrl() {
    return "http://localhost:" + mailHog.getMappedPort(8025);
  }

  /** The codes of the emails sent to the test user, once there are {@code count} of them. */
  private static List<String> waitForEmailedCodes(int count) throws Exception {
    List<String> bodies = List.of();
    for (int i = 0; i < 40; i++) {
      bodies =
          given()
              .baseUri(mailhogUrl())
              .queryParam("kind", "to")
              .queryParam("query", TEST_USER)
              .get("/api/v2/search")
              .jsonPath()
              .getList("items.Content.Body", String.class);
      if (bodies.size() >= count) {
        break;
      }
      Thread.sleep(250);
    }
    assertEquals(count, bodies.size(), "emails sent to " + TEST_USER);
    List<String> codes = new ArrayList<>();
    for (String body : bodies) {
      Matcher code = CODE_IN_EMAIL.matcher(body);
      assertTrue(code.find(), "no code in email: " + body);
      codes.add(code.group(1));
    }
    return codes;
  }

  /** Where a request chain ended: on a page, or on the redirect back to the client. */
  private record Page(String body, String location) {
    boolean shows(String formId) {
      return body != null && body.contains("id=\"" + formId + "\"");
    }

    boolean isSignedIn() {
      return location != null && location.contains("code=");
    }

    @Override
    public String toString() {
      return location != null ? "redirect to " + location : body.replaceAll("\\s+", " ");
    }
  }

  /**
   * One cookie jar. Follows Keycloak's redirects, but not the one back to the client. The jar is
   * kept by hand because Keycloak marks its cookies {@code Secure}, which {@link
   * java.net.CookieManager} does not send back over plain HTTP.
   */
  private static final class Browser {
    private final Map<String, String> cookies = new LinkedHashMap<>();
    private final HttpClient http =
        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build();

    /** Starts a sign-in and enters the username, which sends the first code. */
    Page signInUpToOtpForm() throws Exception {
      Page usernameForm =
          follow(
              HttpRequest.newBuilder()
                  .uri(
                      URI.create(
                          base()
                              + "realms/"
                              + TEST_REALM
                              + "/protocol/openid-connect/auth?response_type=code"
                              + "&client_id=account&scope=openid&redirect_uri="
                              + enc(accountUrl())))
                  .GET());
      Page otpForm = submit(usernameForm, USERNAME_FORM, Map.of("username", TEST_USER));
      assertTrue(otpForm.shows(OTP_FORM), "the code form was expected, got: " + otpForm);
      return otpForm;
    }

    /** Posts the fields to the action of the form on the page. */
    Page submit(Page page, String formId, Map<String, String> fields) throws Exception {
      assertNotNull(page.body, "a page with form '" + formId + "' expected, got: " + page);
      Matcher form =
          Pattern.compile("<form[^>]*id=\"" + formId + "\"[^>]*action=\"([^\"]+)\"")
              .matcher(page.body);
      assertTrue(form.find(), "form '" + formId + "' not found in: " + page);
      String formBody =
          fields.entrySet().stream()
              .map(field -> enc(field.getKey()) + "=" + enc(field.getValue()))
              .collect(Collectors.joining("&"));
      return follow(
          HttpRequest.newBuilder()
              .uri(URI.create(form.group(1).replace("&amp;", "&")))
              .header("Content-Type", "application/x-www-form-urlencoded")
              .POST(HttpRequest.BodyPublishers.ofString(formBody)));
    }

    private Page follow(HttpRequest.Builder next) throws Exception {
      for (int hop = 0; hop < 10; hop++) {
        if (!cookies.isEmpty()) {
          next.setHeader(
              "Cookie",
              cookies.entrySet().stream()
                  .map(cookie -> cookie.getKey() + "=" + cookie.getValue())
                  .collect(Collectors.joining("; ")));
        }
        HttpRequest request = next.build();
        HttpResponse<String> response = http.send(request, HttpResponse.BodyHandlers.ofString());
        for (String header : response.headers().allValues("Set-Cookie")) {
          String[] cookie = header.split(";")[0].split("=", 2);
          if (cookie[1].isBlank()) {
            cookies.remove(cookie[0].trim());
          } else {
            cookies.put(cookie[0].trim(), cookie[1].trim());
          }
        }
        String location = response.headers().firstValue("Location").orElse(null);
        if (response.statusCode() < 300 || response.statusCode() >= 400 || location == null) {
          assertTrue(response.statusCode() < 500, "server error:\n" + response.body());
          return new Page(response.body(), null);
        }
        if (location.startsWith(accountUrl())) {
          return new Page(null, location);
        }
        next = HttpRequest.newBuilder().uri(request.uri().resolve(location)).GET();
      }
      throw new AssertionError("too many redirects");
    }
  }

  private static String enc(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8);
  }
}
