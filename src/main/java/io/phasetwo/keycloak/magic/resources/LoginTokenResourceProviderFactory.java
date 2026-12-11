package io.phasetwo.keycloak.magic.resources;

import com.google.auto.service.AutoService;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.services.resource.RealmResourceProviderFactory;

@JBossLog
@AutoService(RealmResourceProviderFactory.class)
public class LoginTokenResourceProviderFactory implements RealmResourceProviderFactory {

  private static final String ID = "login-token";

  /**
   * SPI option that selects the format of newly issued tokens. Defaults to {@code true} (legacy
   * format). {@code --spi-realm-restapi-extension--login-token--legacy=false} switches to
   * stateless tokens; set it only after every node runs a version that can verify them.
   *
   * <p>The format is a server-side decision: callers of the endpoint cannot choose it. It only
   * affects issuing — tokens of either format are always accepted on redemption.
   */
  static final String CONFIG_LEGACY = "legacy";

  /**
   * SPI option that caps {@code expiration_seconds}: a request for a longer lifetime is rejected
   * with 400. Not set, or {@code 0}: no upper bound.
   */
  static final String CONFIG_MAX_EXPIRATION_SECONDS = "max-expiration-seconds";

  private boolean legacyFormat = true;
  private long maxExpirationSeconds = 0;

  @Override
  public String getId() {
    return ID;
  }

  @Override
  public LoginTokenResourceProvider create(KeycloakSession session) {
    return new LoginTokenResourceProvider(session, legacyFormat, maxExpirationSeconds);
  }

  @Override
  public void init(Config.Scope config) {
    legacyFormat = config.getBoolean(CONFIG_LEGACY, true);
    maxExpirationSeconds = Math.max(0, config.getLong(CONFIG_MAX_EXPIRATION_SECONDS, 0L));
    log.infof("[LT] issuing login tokens in the %s format", legacyFormat ? "legacy" : "stateless");
    if (maxExpirationSeconds > 0) {
      log.infof("[LT] login tokens may be valid for at most %d seconds", maxExpirationSeconds);
    }
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
