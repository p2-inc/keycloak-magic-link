package io.phasetwo.keycloak.magic;

import org.junit.jupiter.api.extension.AfterAllCallback;
import org.junit.jupiter.api.extension.BeforeAllCallback;
import org.junit.jupiter.api.extension.ExtensionContext;
import org.testcontainers.containers.GenericContainer;

/**
 * Starts the test class's Keycloak container with the SPI option {@code
 * max-expiration-seconds} set to {@link #MAX_EXPIRATION_SECONDS}. The limit is a server setting,
 * which is why tests of it need their own server configuration.
 *
 * <p>Works on the public static {@code container} field of the test base classes, like {@link
 * StatelessLoginTokenServer}.
 */
public class LoginTokenLifetimeLimitServer implements BeforeAllCallback, AfterAllCallback {

  /** Above the default lifetime of a token (300), so requests that name none are unaffected. */
  public static final int MAX_EXPIRATION_SECONDS = 3600;

  @Override
  public void beforeAll(ExtensionContext context) throws Exception {
    container(context)
        .withEnv(
            LoginTokenTestSupport.MAX_EXPIRATION_OPTION_ENV,
            String.valueOf(MAX_EXPIRATION_SECONDS));
  }

  @Override
  public void afterAll(ExtensionContext context) throws Exception {
    container(context).getEnvMap().remove(LoginTokenTestSupport.MAX_EXPIRATION_OPTION_ENV);
  }

  private static GenericContainer<?> container(ExtensionContext context) throws Exception {
    return (GenericContainer<?>) context.getRequiredTestClass().getField("container").get(null);
  }
}
