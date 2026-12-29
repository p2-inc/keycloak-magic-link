package io.phasetwo.keycloak.magic.service;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.startsWith;

import io.phasetwo.keycloak.magic.AdminRealmAllowedServer;
import io.phasetwo.keycloak.magic.Helpers;
import io.phasetwo.keycloak.magic.representation.MagicLinkResponse;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

/** With {@code --spi-realm-restapi-extension--magic-link--allow-admin-realm=true}. */
@ExtendWith(AdminRealmAllowedServer.class)
class MagicLinkAdminRealmAllowedTest extends AbstractMagicLinkTest {

  @Test
  void aLinkForTheMasterRealmIsCreated() throws Exception {
    var response = postRequest(keycloak, MagicLinkAdminRealmTest.adminConsoleLink(), REALM);

    assertThat(
        response.getBody().asString(),
        response.getStatusCode(),
        is(Response.Status.OK.getStatusCode()));
    MagicLinkResponse link =
        Helpers.mapper().readValue(response.getBody().asString(), MagicLinkResponse.class);
    assertThat(link.getLink(), startsWith(getAuthUrl() + "/realms/" + REALM + "/"));
    assertThat(link.getUserId(), notNullValue());
  }
}
