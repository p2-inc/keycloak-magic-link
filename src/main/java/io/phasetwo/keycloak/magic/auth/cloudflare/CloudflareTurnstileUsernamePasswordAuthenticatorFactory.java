package io.phasetwo.keycloak.magic.auth.cloudflare;

import com.google.auto.service.AutoService;
import io.phasetwo.keycloak.magic.auth.util.CloudflareTurnstile;
import java.util.ArrayList;
import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

@AutoService(AuthenticatorFactory.class)
public class CloudflareTurnstileUsernamePasswordAuthenticatorFactory
    implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-auth-turnstile-username-password";

  @Override
  public Authenticator create(KeycloakSession session) {
    return new CloudflareTurnstileUsernamePasswordAuthenticator(session);
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getDisplayType() {
    return "Cloudflare Turnstile Username Password Form";
  }

  @Override
  public String getHelpText() {
    return "Validates username/password with Cloudflare Turnstile captcha.";
  }

  @Override
  public String getReferenceCategory() {
    return "password";
  }

  @Override
  public boolean isConfigurable() {
    return true;
  }

  @Override
  public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
    return new AuthenticationExecutionModel.Requirement[] {
      AuthenticationExecutionModel.Requirement.REQUIRED,
      AuthenticationExecutionModel.Requirement.DISABLED
    };
  }

  @Override
  public boolean isUserSetupAllowed() {
    return false;
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return new ArrayList<>(CloudflareTurnstile.configProperties);
  }
}
