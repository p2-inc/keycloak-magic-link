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
 * Characterization: with forceCreate on, the magic link flow auto-creates a brand-new user and
 * emails a link even when the realm has registrationAllowed=false. See
 * magic-link-forcecreate-characterization.cy.ts. Pins current behaviour, flagged for review.
 */
@JBossLog
@org.testcontainers.junit.jupiter.Testcontainers
@EnabledIfSystemProperty(named = "include.cypress", matches = "true")
public class MagicLinkForceCreateCharacterizationTest extends AbstractMagicLinkWithMailhogTest {

  @TestFactory
  @DisplayName("forceCreate overrides realm registrationAllowed (characterization)")
  public List<DynamicContainer> testForceCreateOverridesRegistration()
      throws IOException, InterruptedException, TimeoutException {
    Testcontainers.exposeHostPorts(container.getHttpPort());
    var realm =
        Helpers.loadJson(
            getClass().getResourceAsStream("/realms/magic-link-basic-setup.json"),
            RealmRepresentation.class);
    realm.setRegistrationAllowed(false);
    realm
        .getAuthenticatorConfig()
        .forEach(
            c -> {
              if ("magic-link-config".equals(c.getAlias())) {
                c.getConfig().put("ext-magic-create-nonexistent-user", "true");
              }
            });
    importRealm(realm, keycloak);
    try {
      return runCypressTests(
          "cypress/e2e/magic-link-forcecreate-characterization.cy.ts",
          Map.of("MAILHOG_URL", "http://mailhog:8025"));
    } finally {
      keycloak.realm(realm.getRealm()).remove();
    }
  }
}
