package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY;

import com.google.auto.service.AutoService;
import io.phasetwo.keycloak.magic.MagicLink;
import java.util.List;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.credential.OTPCredentialModel;
import org.keycloak.provider.ProviderConfigProperty;

@JBossLog
@AutoService(AuthenticatorFactory.class)
public class EmailOtpAuthenticatorFactory implements AuthenticatorFactory {

  public static final String PROVIDER_ID = "ext-email-otp";

  private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
    AuthenticationExecutionModel.Requirement.REQUIRED,
    AuthenticationExecutionModel.Requirement.ALTERNATIVE,
    AuthenticationExecutionModel.Requirement.DISABLED
  };

  @Override
  public Authenticator create(KeycloakSession session) {
    return new EmailOtpAuthenticator();
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public String getReferenceCategory() {
    // Must be one of DefaultBruteForceProtector.ALLOWED_AUTHENTICATION_CATEGORIES
    // ("password", "otp", "recovery-authn-codes"), otherwise failedLogin() discards the
    // attempt and brute force counters never increase for a wrong OTP code.
    return OTPCredentialModel.TYPE;
  }

  @Override
  public boolean isConfigurable() {
    return true;
  }

  @Override
  public boolean isUserSetupAllowed() {
    return true;
  }

  @Override
  public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
    return REQUIREMENT_CHOICES;
  }

  @Override
  public String getDisplayType() {
    return "Email OTP";
  }

  @Override
  public String getHelpText() {
    return "Sign in with a one-time-password that will be sent to your email.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    ProviderConfigProperty createUser = new ProviderConfigProperty();
    createUser.setType(ProviderConfigProperty.BOOLEAN_TYPE);
    createUser.setName(CREATE_NONEXISTENT_USER_CONFIG_PROPERTY);
    createUser.setLabel("Force create user");
    createUser.setHelpText(
        "Creates a new user when an email is provided that does not match an existing user.");
    createUser.setDefaultValue(false);

    ProviderConfigProperty subjectWithCode = new ProviderConfigProperty();
    subjectWithCode.setType(ProviderConfigProperty.BOOLEAN_TYPE);
    subjectWithCode.setName(EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY);
    subjectWithCode.setLabel("Email subject with code");
    subjectWithCode.setHelpText("Insert the OTP code into the email subject.");

    ProviderConfigProperty maxAttempts = new ProviderConfigProperty();
    maxAttempts.setType(ProviderConfigProperty.STRING_TYPE);
    maxAttempts.setName(EmailOtpAuthenticator.MAX_OTP_ATTEMPTS_CONFIG_PROPERTY);
    maxAttempts.setLabel("Max OTP attempts");
    maxAttempts.setHelpText(
        "Maximum incorrect access-code guesses allowed per issued code before the code is"
            + " invalidated and the login must start over. 0 disables the cap. Default 3.");
    maxAttempts.setDefaultValue(String.valueOf(EmailOtpAuthenticator.DEFAULT_MAX_OTP_ATTEMPTS));

    return List.of(
        createUser, subjectWithCode, maxAttempts, MagicLink.resetCredentialsOnVerifyProperty());
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
