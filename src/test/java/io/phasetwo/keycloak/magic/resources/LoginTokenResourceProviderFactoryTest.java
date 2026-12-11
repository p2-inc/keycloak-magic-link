package io.phasetwo.keycloak.magic.resources;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;

/** Server options of the {@code login-token} endpoint. */
class LoginTokenResourceProviderFactoryTest {

  private static Config.Scope options(boolean legacy, long maxExpirationSeconds) {
    Config.Scope scope = mock(Config.Scope.class);
    when(scope.getBoolean(eq("legacy"), anyBoolean())).thenReturn(legacy);
    when(scope.getLong(eq("max-expiration-seconds"), anyLong())).thenReturn(maxExpirationSeconds);
    return scope;
  }

  @Test
  void theEndpointIsMountedAsLoginToken() {
    assertEquals("login-token", new LoginTokenResourceProviderFactory().getId());
  }

  @Test
  void unsetOptionsMeanLegacyTokensWithoutALifetimeLimit() {
    Config.Scope scope = mock(Config.Scope.class);
    when(scope.getBoolean(eq("legacy"), anyBoolean())).thenAnswer(call -> call.getArgument(1));
    when(scope.getLong(eq("max-expiration-seconds"), anyLong()))
        .thenAnswer(call -> call.getArgument(1));

    new LoginTokenResourceProviderFactory().init(scope);

    verify(scope).getBoolean("legacy", true);
    verify(scope).getLong("max-expiration-seconds", 0L);
  }

  @Test
  void theFactoryCreatesTheEndpointForEveryConfiguration() {
    for (Config.Scope scope :
        new Config.Scope[] {options(true, 0), options(false, 3600), options(false, -5)}) {
      LoginTokenResourceProviderFactory factory = new LoginTokenResourceProviderFactory();
      factory.init(scope);
      factory.postInit(null);

      assertInstanceOf(
          LoginTokenResourceProvider.class, factory.create(mock(KeycloakSession.class)));
      factory.close();
    }
  }
}
