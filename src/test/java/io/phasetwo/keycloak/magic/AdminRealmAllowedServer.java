package io.phasetwo.keycloak.magic;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.testcontainers.containers.GenericContainer;

/**
 * Starts the test class's Keycloak container with the provider option {@code
 * --spi-realm-restapi-extension--magic-link--allow-admin-realm=true}, which allows magic links for
 * the {@code master} realm.
 *
 * <p>Works on the public static {@code container} field of the test base classes, like {@link
 * LoginTokenLifetimeLimitServer}.
 */
public class AdminRealmAllowedServer implements BeforeAllCallback, AfterAllCallback {

  public static final String OPTION_ENV =
      "KC_SPI_REALM_RESTAPI_EXTENSION__MAGIC_LINK__ALLOW_ADMIN_REALM";

  @Override
  public void beforeAll(ExtensionContext context) throws Exception {
    container(context).withEnv(OPTION_ENV, "true");
  }

  @Override
  public void afterAll(ExtensionContext context) throws Exception {
    container(context).getEnvMap().remove(OPTION_ENV);
  }

  private static GenericContainer<?> container(ExtensionContext context) throws Exception {
    return (GenericContainer<?>) context.getRequiredTestClass().getField("container").get(null);
  }
}
