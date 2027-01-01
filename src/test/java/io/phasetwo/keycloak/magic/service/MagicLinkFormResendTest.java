package io.phasetwo.keycloak.magic.service;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;

import io.phasetwo.keycloak.magic.Helpers;
import io.restassured.response.Response;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;
import org.testcontainers.Testcontainers;

/**
 * Resending the magic link must keep the typed username in the page header. Before, the resend
 * form posted no username, so the authenticator replaced the typed username with the account's
 * email address, disclosing the address of anyone whose username is known.
 */
public class MagicLinkFormResendTest extends AbstractMagicLinkTest {

  private static final Pattern LOGIN_FORM = Pattern.compile("<form[^>]*id=\"kc-form-login\"[^>]*>");
  private static final Pattern RESEND_FORM = Pattern.compile("<form[^>]*method=\"post\"[^>]*>");
  private static final Pattern ACTION = Pattern.compile("action=\"([^\"]+)\"");
  private static final Pattern ATTEMPTED_USERNAME =
      Pattern.compile("<label id=\"kc-attempted-username\">([^<]*)</label>");

  @Test
  void resendKeepsTypedUsername() {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    RealmRepresentation realm =
        Helpers.loadJson(
            getClass().getResourceAsStream("/realms/magic-link-basic-setup.json"),
            RealmRepresentation.class);
    UserRepresentation user = realm.getUsers().getFirst();
    user.setUsername("testuser");
    importRealm(realm, keycloak);
    try {
      Response loginPage =
          given()
              .baseUri(container.getAuthServerUrl())
              .queryParam("client_id", "security-admin-console")
              .queryParam(
                  "redirect_uri", "https://localhost/auth/admin/" + realm.getRealm() + "/console/")
              .queryParam("response_type", "code")
              .queryParam("scope", "openid")
              .queryParam("code_challenge", "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
              .queryParam("code_challenge_method", "S256")
              .when()
              .get("realms/" + realm.getRealm() + "/protocol/openid-connect/auth")
              .then()
              .statusCode(200)
              .extract()
              .response();
      Map<String, String> cookies = new HashMap<>(loginPage.getCookies());

      Response sent =
          given()
              .cookies(cookies)
              .formParam("username", "testuser")
              .when()
              .post(formAction(LOGIN_FORM, loginPage))
              .then()
              .statusCode(200)
              .extract()
              .response();
      assertThat(attemptedUsername(sent), is("testuser"));
      cookies.putAll(sent.getCookies());

      Response resent =
          given()
              .cookies(cookies)
              .when()
              .post(formAction(RESEND_FORM, sent))
              .then()
              .statusCode(200)
              .extract()
              .response();
      assertThat(attemptedUsername(resent), is("testuser"));
    } finally {
      keycloak.realm(realm.getRealm()).remove();
    }
  }

  private static String formAction(Pattern formPattern, Response page) {
    Matcher form = formPattern.matcher(page.asString());
    assertThat("form found in: " + page.asString(), form.find());
    Matcher action = ACTION.matcher(form.group());
    assertThat("form action found", action.find());
    return action.group(1).replace("&amp;", "&");
  }

  private static String attemptedUsername(Response page) {
    Matcher label = ATTEMPTED_USERNAME.matcher(page.asString());
    assertThat("attempted username found in: " + page.asString(), label.find());
    return label.group(1);
  }
}
