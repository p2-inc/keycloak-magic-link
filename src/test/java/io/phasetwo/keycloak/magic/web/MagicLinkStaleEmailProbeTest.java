package io.phasetwo.keycloak.magic.web;

import static io.restassured.RestAssured.given;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;

import io.phasetwo.keycloak.magic.Helpers;
import io.phasetwo.keycloak.magic.representation.MagicLinkRequest;
import io.phasetwo.keycloak.magic.representation.MagicLinkResponse;
import lombok.extern.jbosslog.JBossLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.admin.client.resource.UserResource;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.representations.idm.UserRepresentation;

/**
 * Security probe for the passwordless browser login use case: a magic link minted before the
 * account's email changed must not verify the new, unproven email.
 *
 * <p>Threat: an account's email is changed to an address the user has never controlled (by the user
 * on a compromised session, by a careless admin, or as a stale link left over from before a change).
 * A magic link is proof of control of the address it was sent to, so clicking a link minted for the
 * OLD address must not confer "verified" on the NEW address.
 *
 * <p>This locks in that behaviour. {@code MagicLinkActionToken} now carries the email it was minted
 * for ({@code eml}), stamped in {@code MagicLink.createActionToken}, and
 * {@code MagicLinkActionTokenHandler#handleToken} marks the email verified only when it still
 * matches the account's current address. (Was a finding: the token carried no email and verified
 * whatever address the account currently had.)
 */
@JBossLog
@org.testcontainers.junit.jupiter.Testcontainers
@EnabledIfSystemProperty(named = "include.cypress", matches = "true")
public class MagicLinkStaleEmailProbeTest extends AbstractMagicLinkTest {

  @Test
  @DisplayName("A stale magic link must not verify an email changed after it was minted")
  public void staleLinkDoesNotVerifyChangedEmail() throws Exception {
    RealmRepresentation testRealm = importRealm("/realms/magic-link-basic-setup.json");
    String realm = testRealm.getRealm();

    UserRepresentation user =
        Helpers.createUser(keycloak, realm, "victim", "old-address@phasetwo.io", "Vic", "Tim");

    // Mint a magic link for the account as it stands (bound to the user id).
    MagicLinkRequest request = new MagicLinkRequest();
    request.setUsername(user.getUsername());
    request.setEmail("old-address@phasetwo.io");
    request.setClientId("account");
    request.setRedirectUri(getAuthUrl() + "/realms/" + realm + "/account/");
    request.setExpirationSeconds(600);
    request.setForceCreate(false);
    request.setSendEmail(false);

    MagicLinkResponse linkResponse =
        given()
            .baseUri(getAuthUrl())
            .auth()
            .oauth2(keycloak.tokenManager().getAccessTokenString())
            .contentType("application/json")
            .body(Helpers.toJsonString(request))
            .post("realms/" + realm + "/magic-link")
            .then()
            .statusCode(200)
            .extract()
            .as(MagicLinkResponse.class);
    assertThat(linkResponse.getLink(), notNullValue());
    String link = linkResponse.getLink();
    UserResource userResource = keycloak.realm(realm).users().get(user.getId());

    // Positive control: with the account's email unchanged, following the link DOES verify it. This
    // proves the GET actually reaches the handler's verify branch -- without it, the guard
    // assertion
    // below could pass merely because the GET never reached that branch (consumed token, error
    // page,
    // dropped param). An admin-minted link is reusable by default, so the same link is followed
    // again
    // for the guard check.
    UserRepresentation rep = userResource.toRepresentation();
    rep.setEmailVerified(false);
    userResource.update(rep);
    given().redirects().follow(false).urlEncodingEnabled(false).get(link);
    assertThat(
        "control: a magic link for the account's current email must verify it (confirms the GET"
            + " reaches the verify path)",
        userResource.toRepresentation().isEmailVerified(),
        is(true));

    // The account's email is changed to an address the user has never proven control of.
    rep = userResource.toRepresentation();
    rep.setEmail("attacker-controlled@evil.test");
    rep.setEmailVerified(false);
    userResource.update(rep);

    // Someone follows the same (reusable) link again.
    given().redirects().follow(false).urlEncodingEnabled(false).get(link);

    // Safe behaviour: the new, unproven email must NOT have become verified.
    boolean verified = userResource.toRepresentation().isEmailVerified();
    assertThat(
        "clicking a magic link minted before the email changed must not verify the new, unproven"
            + " email",
        verified,
        is(false));
  }
}
