package io.phasetwo.keycloak.magic.web;

import io.phasetwo.keycloak.magic.Helpers;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeoutException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.idm.RealmRepresentation;
import org.testcontainers.Testcontainers;

/**
 * Security guard for the magic link continuation flow: a link minted for one address must not verify
 * a different address the account is changed to before the link is approved. See
 * continuation-stale-email.cy.ts. This is the continuation-flow twin of the standard magic link's
 * {@link MagicLinkStaleEmailProbeTest}; confirmation binds the "verified" decision to the address the
 * link was minted for (recorded as an auth-session note when the link was sent).
 */
@org.testcontainers.junit.jupiter.Testcontainers
@EnabledIfSystemProperty(named = "include.cypress", matches = "true")
public class MagicLinkContinuationStaleEmailProbeTest extends AbstractMagicLinkWithMailhogTest {

  @TestFactory
  @DisplayName("Continuation: approving an old link must not verify a changed email")
  public List<DynamicContainer> testChangedEmailNotVerified()
      throws IOException, InterruptedException, TimeoutException {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    var realm =
        Helpers.loadJson(
            getClass().getResourceAsStream("/realms/magic-link-basic-setup.json"),
            RealmRepresentation.class);
    realm
        .getAuthenticationFlows()
        .forEach(
            flow ->
                flow.getAuthenticationExecutions()
                    .forEach(
                        execution -> {
                          if ("ext-magic-form".equals(execution.getAuthenticator())) {
                            execution.setAuthenticator("magic-link-continuation-form");
                          }
                        }));
    importRealm(realm, keycloak);
    try {
      return runCypressTests(
          "cypress/e2e/continuation-stale-email.cy.ts",
          Map.of(
              "MAILHOG_URL", "http://mailhog:8025",
              "KC_ADMIN_USER", container.getAdminUsername(),
              "KC_ADMIN_PASSWORD", container.getAdminPassword()));
    } finally {
      keycloak.realm(realm.getRealm()).remove();
    }
  }
}
