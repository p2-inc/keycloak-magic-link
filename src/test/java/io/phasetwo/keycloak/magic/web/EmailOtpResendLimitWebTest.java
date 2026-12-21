package io.phasetwo.keycloak.magic.web;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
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
import org.testcontainers.Testcontainers;

/**
 * Resend limits of the Email OTP authenticator against a real Keycloak: drives the login pages
 * over plain HTTP and counts the emails that arrive in MailHog.
 */
@JBossLog
@org.testcontainers.junit.jupiter.Testcontainers
public class EmailOtpResendLimitWebTest extends AbstractMagicLinkWithMailhogTest {

  private static final String TEST_REALM = "email-otp-realm";
  private static final String TEST_USER = "testuser@phasetwo.io";
  private static final String CONFIG_ALIAS = "email-otp-config";

  private static final String COOLDOWN_TEXT = "Please wait";
  private static final String TOO_MANY_RESENDS_TEXT = "No more access codes can be sent";

  private static final Pattern FORM_ACTION =
      Pattern.compile("<form[^>]*action=\"([^\"]+)\"", Pattern.CASE_INSENSITIVE);
  private static final Pattern OTP_CODE = Pattern.compile("Code:\\s*(\\d{6})");

  @BeforeEach
  public void setupRealmAndClearMail() {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    importRealm("/realms/email-otp-basic-setup.json");
    given().baseUri(mailhogUrl()).delete("/api/v1/messages").then().statusCode(200);
  }

  @Test
  public void resendWithinTheDefaultCooldownSendsNoEmail() throws Exception {
    HttpClient browser = newBrowser();
    String otpForm = startLogin(browser);
    waitForMail(1);

    HttpResponse<String> response = postForm(browser, formAction(otpForm), "resend=");
    assertEquals(200, response.statusCode());
    assertTrue(response.body().contains(COOLDOWN_TEXT), response::body);

    Thread.sleep(2000); // settle time before asserting that nothing was sent
    assertEquals(1, mailCount(), "a resend inside the cooldown must not send an email");
  }

  @Test
  public void resendsAfterTheCooldownWorkUntilTheMaximum() throws Exception {
    configure(Map.of(EmailOtpAuthenticator.RESEND_COOLDOWN_CONFIG_PROPERTY, "1"));
    HttpClient browser = newBrowser();
    String page = startLogin(browser);
    waitForMail(1);

    for (int i = 1; i <= EmailOtpAuthenticator.DEFAULT_MAX_RESENDS; i++) {
      Thread.sleep(1500);
      HttpResponse<String> response = postForm(browser, formAction(page), "resend=");
      assertEquals(200, response.statusCode());
      page = response.body();
      assertTrue(!page.contains(COOLDOWN_TEXT) && !page.contains(TOO_MANY_RESENDS_TEXT), page);
      waitForMail(1 + i);
    }

    Thread.sleep(1500);
    HttpResponse<String> refused = postForm(browser, formAction(page), "resend=");
    assertEquals(200, refused.statusCode());
    assertTrue(refused.body().contains(TOO_MANY_RESENDS_TEXT), refused::body);

    Thread.sleep(2000);
    int sent = 1 + EmailOtpAuthenticator.DEFAULT_MAX_RESENDS;
    assertEquals(sent, mailCount(), "no email may be sent beyond the maximum");

    // The last code that was sent still signs the user in.
    HttpResponse<String> login =
        postForm(browser, formAction(refused.body()), "otp=" + latestCode());
    assertEquals(302, login.statusCode(), login::body);
    assertTrue(
        login.headers().firstValue("Location").orElse("").contains("code="),
        "authorization code expected after the correct OTP");
  }

  // ---------------------------------------------------------------------------
  // helpers
  // ---------------------------------------------------------------------------

  private void configure(Map<String, String> values) {
    AuthenticationManagementResource flows = keycloak.realm(TEST_REALM).flows();
    AuthenticatorConfigRepresentation config =
        flows.getExecutions("Email OTP forms").stream()
            .filter(e -> e.getAuthenticationConfig() != null)
            .map(e -> flows.getAuthenticatorConfig(e.getAuthenticationConfig()))
            .filter(c -> CONFIG_ALIAS.equals(c.getAlias()))
            .findFirst()
            .orElseThrow();
    Map<String, String> merged = new LinkedHashMap<>(config.getConfig());
    merged.putAll(values);
    config.setConfig(merged);
    flows.updateAuthenticatorConfig(config.getId(), config);
  }

  /** Starts the browser flow and submits the username; returns the OTP form HTML. */
  private String startLogin(HttpClient browser) throws Exception {
    HttpResponse<String> login = get(browser, authorizationUrl());
    assertEquals(200, login.statusCode(), login::body);
    HttpResponse<String> otpForm =
        postForm(browser, formAction(login.body()), "username=" + enc(TEST_USER));
    assertEquals(200, otpForm.statusCode(), otpForm::body);
    assertTrue(otpForm.body().contains("name=\"otp\""), otpForm::body);
    return otpForm.body();
  }

  private static String authorizationUrl() {
    return base()
        + "realms/"
        + TEST_REALM
        + "/protocol/openid-connect/auth?client_id=account&response_type=code&scope=openid"
        + "&redirect_uri="
        + enc(base() + "realms/" + TEST_REALM + "/account/");
  }

  private static String base() {
    String base = getAuthUrl();
    return base.endsWith("/") ? base : base + "/";
  }

  private static HttpClient newBrowser() {
    return HttpClient.newBuilder()
        .cookieHandler(new TestCookieJar())
        .followRedirects(HttpClient.Redirect.NEVER)
        .build();
  }

  /**
   * Minimal cookie jar: the JDK's CookieManager never replays Keycloak's {@code Secure} auth
   * cookies over plain http, which drops the authentication session between requests.
   */
  private static final class TestCookieJar extends java.net.CookieHandler {
    private final Map<String, String> cookies = new LinkedHashMap<>();

    @Override
    public Map<String, List<String>> get(URI uri, Map<String, List<String>> requestHeaders) {
      if (cookies.isEmpty()) return Map.of();
      String header =
          cookies.entrySet().stream()
              .map(e -> e.getKey() + "=" + e.getValue())
              .collect(Collectors.joining("; "));
      return Map.of("Cookie", List.of(header));
    }

    @Override
    public void put(URI uri, Map<String, List<String>> responseHeaders) {
      responseHeaders.forEach(
          (name, values) -> {
            if (!"set-cookie".equalsIgnoreCase(name)) return;
            for (String value : values) {
              String pair = value.split(";", 2)[0];
              int eq = pair.indexOf('=');
              if (eq > 0) {
                cookies.put(pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
              }
            }
          });
    }
  }

  private static HttpResponse<String> get(HttpClient client, String url) throws Exception {
    return client.send(
        HttpRequest.newBuilder().uri(URI.create(url)).GET().build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static HttpResponse<String> postForm(HttpClient client, String url, String body)
      throws Exception {
    return client.send(
        HttpRequest.newBuilder()
            .uri(URI.create(url))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(body))
            .build(),
        HttpResponse.BodyHandlers.ofString());
  }

  private static String formAction(String html) {
    Matcher m = FORM_ACTION.matcher(html);
    assertTrue(m.find(), "no form action found in page:\n" + html);
    return m.group(1).replace("&amp;", "&");
  }

  private static String enc(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8);
  }

  private static String mailhogUrl() {
    return "http://localhost:" + mailHog.getMappedPort(8025);
  }

  private static int mailCount() {
    return given()
        .baseUri(mailhogUrl())
        .queryParam("kind", "to")
        .queryParam("query", TEST_USER)
        .get("/api/v2/search")
        .jsonPath()
        .getInt("total");
  }

  private static void waitForMail(int count) throws Exception {
    for (int i = 0; i < 40; i++) {
      if (mailCount() >= count) return;
      Thread.sleep(500);
    }
    throw new AssertionError("expected " + count + " emails, got " + mailCount());
  }

  /** The OTP code in the newest email (MailHog lists the newest message first). */
  private static String latestCode() {
    List<String> bodies =
        given()
            .baseUri(mailhogUrl())
            .queryParam("kind", "to")
            .queryParam("query", TEST_USER)
            .get("/api/v2/search")
            .jsonPath()
            .getList("items.Content.Body");
    Matcher m = OTP_CODE.matcher(bodies.get(0).replace("=\r\n", "").replace("=\n", ""));
    assertTrue(m.find(), "no OTP code in the newest email");
    return m.group(1);
  }
}
