package io.phasetwo.keycloak.magic.web;

import io.phasetwo.keycloak.magic.Helpers;
import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeoutException;
import lombok.extern.jbosslog.JBossLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicContainer;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.keycloak.representations.idm.RealmRepresentation;
import org.testcontainers.Testcontainers;

/**
 * Regression guard: a magic link minted with reuse disabled cannot be replayed. See
 * magic-link-single-use.cy.ts. This is the mitigation for the reusable-by-default finding.
 */
@JBossLog
@org.testcontainers.junit.jupiter.Testcontainers
@EnabledIfSystemProperty(named = "include.cypress", matches = "true")
public class MagicLinkSingleUseRegressionTest extends AbstractMagicLinkWithMailhogTest {

  @TestFactory
  @DisplayName("A single-use magic link cannot be redeemed a second time")
  public List<DynamicContainer> testSingleUse()
      throws IOException, InterruptedException, TimeoutException {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    var realm =
        Helpers.loadJson(
            getClass().getResourceAsStream("/realms/magic-link-basic-setup.json"),
            RealmRepresentation.class);
    realm
        .getAuthenticatorConfig()
        .forEach(
            c -> {
              if ("magic-link-config".equals(c.getAlias())) {
                c.getConfig().put("ext-magic-allow-token-reuse", "false");
              }
            });
    importRealm(realm, keycloak);
    assignEachUserAccountManagementRoles(realm);
    var client =
        keycloak.realms().realm(realm.getRealm()).clients().findByClientId("account").getFirst();
    client.setName("Account Console");
    keycloak.realms().realm(realm.getRealm()).clients().get(client.getId()).update(client);
    try {
      return runCypressTests(
          "cypress/e2e/magic-link-single-use.cy.ts",
          Map.of(
              "MAILHOG_URL", "http://mailhog:8025",
              "KC_ADMIN_USER", container.getAdminUsername(),
              "KC_ADMIN_PASSWORD", container.getAdminPassword()));
    } finally {
      keycloak.realm(realm.getRealm()).remove();
    }
  }
}
