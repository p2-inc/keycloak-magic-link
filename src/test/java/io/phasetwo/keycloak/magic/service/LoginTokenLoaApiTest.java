package io.phasetwo.keycloak.magic.service;

import static io.phasetwo.keycloak.magic.service.LoginFlowBrowser.REDIRECT_URI;
import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import io.phasetwo.keycloak.magic.Helpers;
import io.phasetwo.keycloak.magic.representation.LoginTokenRequest;
import io.phasetwo.keycloak.magic.service.LoginFlowBrowser.Browser;
import io.phasetwo.keycloak.magic.service.LoginFlowBrowser.Step;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.testcontainers.Testcontainers;

/**
 * A Login Token in a step-up flow: one conditional sub-flow per level of authentication, each
 * prompting unless its level was reached.
 *
 * <p>Keycloak's level condition accepts only an entry for exactly its own level; a higher level
 * does not stand in for a lower one. A level 2 token therefore has to leave level 1 behind as
 * well, in the user session, or the next login by cookie is prompted although the user is
 * signed in at the higher level.
 */
class LoginTokenLoaApiTest extends AbstractMagicLinkTest {

  private static final String REALM_SETUP = "/realms/login-token-loa-test-setup.json";
  private static final String TEST_REALM = "test-realm-login-token-loa";
  private static final String TEST_CLIENT = "loa-test-client";
  private static final String USER = "usera@phasetwo.io";
  private static final String PROMPT = "kc-form-login";

  @Test
  void aLevelTwoTokenSignsInAtLevelTwoWithoutAPrompt() throws Exception {
    setUpRealm();

    Step done = new Browser().open(authUrl("2", token(2)));

    assertEquals("2", acrOf(done), "the token's level must be the level of the login: " + done);
  }

  @Test
  void afterALevelTwoToken_aLoginByCookieAtLevelTwoIsNotPrompted() throws Exception {
    setUpRealm();
    Browser browser = new Browser();
    assertNotNull(browser.open(authUrl("2", token(2))).code());

    Step again = browser.open(authUrl("2", null));

    assertEquals("2", acrOf(again), "the session must satisfy level 2 by cookie: " + again);
  }

  @Test
  void afterALevelTwoToken_aLoginByCookieAtLevelOneIsNotPrompted() throws Exception {
    setUpRealm();
    Browser browser = new Browser();
    assertNotNull(browser.open(authUrl("2", token(2))).code());

    Step again = browser.open(authUrl("1", null));

    assertNotNull(again.code(), "level 2 must cover a request for level 1: " + again);
  }

  @Test
  void afterALevelTwoToken_aLoginByCookieWithoutRequestedLevelIsNotPrompted() throws Exception {
    setUpRealm();
    Browser browser = new Browser();
    assertNotNull(browser.open(authUrl("2", token(2))).code());

    Step again = browser.open(authUrl(null, null));

    assertNotNull(again.code(), "a signed-in user must not be prompted: " + again);
  }

  @Test
  void aLevelOneTokenDoesNotGrantLevelTwo() throws Exception {
    setUpRealm();
    Browser browser = new Browser();
    assertEquals("1", acrOf(browser.open(authUrl("1", token(1)))));

    Step stepUp = browser.open(authUrl("2", null));

    assertNull(stepUp.code(), "level 2 was never reached and must be asked for: " + stepUp);
    assertEquals(true, stepUp.shows(PROMPT), "the step-up prompt must be shown: " + stepUp);
  }

  // --- Arranging ------------------------------------------------------------------------------

  private void setUpRealm() {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    importRealm(REALM_SETUP);
  }

  /** Issues an unlimited token of the given level and returns its {@code login_hint}. */
  private String token(int loa) throws Exception {
    LoginTokenRequest req = new LoginTokenRequest();
    req.setEmail(USER);
    req.setClientId(TEST_CLIENT);
    req.setForceSessionLoa(loa);
    req.setMaxUses(0);
    return given()
        .baseUri(getAuthUrl())
        .auth()
        .oauth2(keycloak.tokenManager().getAccessTokenString())
        .contentType("application/json")
        .body(Helpers.toJsonString(req))
        .post("realms/" + TEST_REALM + "/login-token")
        .then()
        .statusCode(200)
        .extract()
        .jsonPath()
        .getString("login_hint");
  }

  /** An authorization request, optionally for a level and optionally carrying a token. */
  private static String authUrl(String acrValues, String loginHint) {
    String base = getAuthUrl().endsWith("/") ? getAuthUrl() : getAuthUrl() + "/";
    StringBuilder url =
        new StringBuilder(base)
            .append("realms/")
            .append(TEST_REALM)
            .append("/protocol/openid-connect/auth?client_id=")
            .append(TEST_CLIENT)
            .append("&response_type=code&scope=openid&redirect_uri=")
            .append(URLEncoder.encode(REDIRECT_URI, StandardCharsets.UTF_8));
    if (acrValues != null) {
      url.append("&acr_values=").append(acrValues);
    }
    if (loginHint != null) {
      url.append("&login_hint=").append(URLEncoder.encode(loginHint, StandardCharsets.UTF_8));
    }
    return url.toString();
  }

  /** Exchanges the code the login ended with and returns the {@code acr} claim of the ID token. */
  private static String acrOf(Step done) throws Exception {
    assertNotNull(done.code(), "the login must end at the client with a code: " + done);
    String idToken =
        given()
            .baseUri(getAuthUrl())
            .contentType("application/x-www-form-urlencoded")
            .formParam("grant_type", "authorization_code")
            .formParam("client_id", TEST_CLIENT)
            .formParam("code", done.code())
            .formParam("redirect_uri", REDIRECT_URI)
            .post("realms/" + TEST_REALM + "/protocol/openid-connect/token")
            .then()
            .statusCode(200)
            .extract()
            .jsonPath()
            .getString("id_token");
    return String.valueOf(AbstractLoginTokenApiTest.decodeJwtPayload(idToken).get("acr"));
  }
}
