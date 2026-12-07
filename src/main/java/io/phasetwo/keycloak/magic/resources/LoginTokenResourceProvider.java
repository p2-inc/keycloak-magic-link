package io.phasetwo.keycloak.magic.resources;

import org.keycloak.models.KeycloakSession;

public class LoginTokenResourceProvider extends BaseRealmResourceProvider {

  private final boolean legacyFormat;
  private final long maxExpirationSeconds;

  public LoginTokenResourceProvider(
      KeycloakSession session, boolean legacyFormat, long maxExpirationSeconds) {
    super(session);
    this.legacyFormat = legacyFormat;
    this.maxExpirationSeconds = maxExpirationSeconds;
  }

  @Override
  public Object getRealmResource() {
    LoginTokenResource resource =
        new LoginTokenResource(session, legacyFormat, maxExpirationSeconds);
    resource.setup();
    return resource;
  }
}
