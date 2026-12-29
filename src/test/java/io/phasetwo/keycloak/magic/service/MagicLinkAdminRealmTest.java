package io.phasetwo.keycloak.magic.service;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;

import io.phasetwo.keycloak.magic.representation.MagicLinkRequest;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;

/**
 * Without the provider option {@code allow-admin-realm}, the resource refuses magic links for the
 * {@code master} realm. {@link MagicLinkAdminRealmAllowedTest} covers the option.
 */
class MagicLinkAdminRealmTest extends AbstractMagicLinkTest {

  @Test
  void aLinkForTheMasterRealmIsRefused() throws Exception {
    var response = postRequest(keycloak, adminConsoleLink(), REALM);

    assertThat(response.getStatusCode(), not(is(Response.Status.OK.getStatusCode())));
  }

  /** A link for the {@code master} realm's {@code admin} user into its admin console. */
  static MagicLinkRequest adminConsoleLink() {
    MagicLinkRequest request = new MagicLinkRequest();
    request.setUsername(container.getAdminUsername());
    request.setClientId("security-admin-console");
    request.setRedirectUri(getAuthUrl() + "/admin/" + REALM + "/console/");
    request.setExpirationSeconds(60);
    request.setSendEmail(false);
    return request;
  }
}
