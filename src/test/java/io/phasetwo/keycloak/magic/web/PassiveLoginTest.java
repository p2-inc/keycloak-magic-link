package io.phasetwo.keycloak.magic.web;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import lombok.extern.jbosslog.JBossLog;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.representations.idm.RealmRepresentation;
import org.testcontainers.Testcontainers;

/**
 * Passive authentication requests ({@code prompt=none}) must not trigger emails or create users.
 *
 * <p>Each flow mirrors a common setup: cookie, then the {@code organization} authenticator, then
 * one of this extension's authenticators. With a {@code login_hint} whose domain maps to no
 * organization, {@code organization} stores the hint as the attempted username and steps aside,
 * so the next authenticator would skip its form and act on that username straight away.
 */
@JBossLog
@org.testcontainers.junit.jupiter.Testcontainers
public class PassiveLoginTest extends AbstractMagicLinkWithMailhogTest {

  private static final String TEST_REALM = "passive-test-realm";
  private static final String TEST_CLIENT = "passive-test-client";
  private static final String REDIRECT_URI = "http://localhost/callback";

  private static final String KNOWN_EMAIL = "pending@phasetwo.io";
  private static final String UNKNOWN_EMAIL = "newcomer@phasetwo.io";

  @BeforeEach
  public void setupRealmAndClearMail() {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    importRealm("/realms/passive-login-setup.json");
    given().baseUri(mailhogUrl()).delete("/api/v1/messages").then().statusCode(200);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "passive-magic-form",
        "passive-magic-link-continuation",
        "passive-activation-gate",
        "passive-email-otp"
      })
  public void passiveRequest_returnsLoginRequired_andSendsNoEmail(String flow) throws Exception {
    useBrowserFlow(flow);

    HttpResponse<String> response = get(authorizationUrl(KNOWN_EMAIL, true));

    assertLoginRequired(response);
    Thread.sleep(2000); // settle time before asserting that nothing was sent
    assertEquals(0, mailCount(KNOWN_EMAIL), "no email may be sent on a passive request");
  }

  /**
   * Control for the passive test: the same request without {@code prompt=none} reaches the
   * authenticator through the attempted username and sends the email. Without this, the passive
   * test would also pass if the flow never got that far.
   */
  @ParameterizedTest
  @ValueSource(
      strings = {
        "passive-magic-form",
        "passive-magic-link-continuation",
        "passive-activation-gate",
        "passive-email-otp"
      })
  public void interactiveRequest_withLoginHint_sendsEmail(String flow) throws Exception {
    useBrowserFlow(flow);

    HttpResponse<String> response = get(authorizationUrl(KNOWN_EMAIL, false));

    assertEquals(200, response.statusCode(), () -> "unexpected response:\n" + response.body());
    assertTrue(waitForMailCount(KNOWN_EMAIL, 1), "the authenticator should send its email");
  }

  @Test
  public void passiveRequest_doesNotCreateUser() throws Exception {
    useBrowserFlow("passive-magic-form");

    HttpResponse<String> response = get(authorizationUrl(UNKNOWN_EMAIL, true));

    assertLoginRequired(response);
    assertTrue(
        keycloak.realm(TEST_REALM).users().searchByEmail(UNKNOWN_EMAIL, true).isEmpty(),
        "no user may be created on a passive request");
    assertEquals(0, mailCount(UNKNOWN_EMAIL), "no email may be sent on a passive request");
  }

  @Test
  public void passiveRequest_activeOrgNonMember_returnsLoginRequired() throws Exception {
    useBrowserFlow("passive-active-org");

    HttpResponse<String> response = get(authorizationUrl(KNOWN_EMAIL, true));

    assertLoginRequired(response);
    assertEquals(0, mailCount(KNOWN_EMAIL), "no email may be sent on a passive request");
  }

  /** Control for the Active Org test: interactively, the non-member reaches the denial page. */
  @Test
  public void interactiveRequest_activeOrgNonMember_isDenied() throws Exception {
    useBrowserFlow("passive-active-org");

    HttpResponse<String> response = get(authorizationUrl(KNOWN_EMAIL, false));

    assertEquals(403, response.statusCode(), () -> "unexpected response:\n" + response.body());
  }

  // ---------------------------------------------------------------------------
  // helpers
  // ---------------------------------------------------------------------------

  private static void useBrowserFlow(String alias) {
    RealmRepresentation realm = keycloak.realm(TEST_REALM).toRepresentation();
    realm.setBrowserFlow(alias);
    keycloak.realm(TEST_REALM).update(realm);
  }

  private static void assertLoginRequired(HttpResponse<String> response) {
    String location = response.headers().firstValue("Location").orElse(null);
    assertEquals(
        302,
        response.statusCode(),
        () -> "expected a redirect to the client, got:\n" + response.body());
    assertTrue(
        location != null && location.startsWith(REDIRECT_URI),
        "redirect to the client expected, got " + location);
    assertTrue(location.contains("error=login_required"), "login_required expected: " + location);
  }

  private static String authorizationUrl(String loginHint, boolean passive) {
    return base()
        + "realms/"
        + TEST_REALM
        + "/protocol/openid-connect/auth?client_id="
        + TEST_CLIENT
        + "&redirect_uri="
        + enc(REDIRECT_URI)
        + "&response_type=code&scope=openid"
        + "&login_hint="
        + enc(loginHint)
        + (passive ? "&prompt=none" : "");
  }

  private static HttpResponse<String> get(String url) throws Exception {
    return HttpClient.newBuilder()
        .followRedirects(HttpClient.Redirect.NEVER)
        .build()
        .send(
            HttpRequest.newBuilder().uri(URI.create(url)).GET().build(),
            HttpResponse.BodyHandlers.ofString());
  }

  private static String base() {
    String base = getAuthUrl();
    return base.endsWith("/") ? base : base + "/";
  }

  private static String enc(String s) {
    return URLEncoder.encode(s, StandardCharsets.UTF_8);
  }

  private static String mailhogUrl() {
    return "http://localhost:" + mailHog.getMappedPort(8025);
  }

  private static int mailCount(String to) {
    return given()
        .baseUri(mailhogUrl())
        .queryParam("kind", "to")
        .queryParam("query", to)
        .get("/api/v2/search")
        .jsonPath()
        .getInt("total");
  }

  private static boolean waitForMailCount(String to, int count) throws Exception {
    for (int i = 0; i < 40; i++) {
      if (mailCount(to) >= count) {
        return true;
      }
      Thread.sleep(250);
    }
    return false;
  }
}
