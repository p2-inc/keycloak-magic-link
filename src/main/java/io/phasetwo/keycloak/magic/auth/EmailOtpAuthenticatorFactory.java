package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY;

import com.google.auto.service.AutoService;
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

    return List.of(
        createUser,
        subjectWithCode,
        limit(
            EmailOtpAuthenticator.CODE_LIFESPAN_CONFIG_PROPERTY,
            "Code lifespan (seconds)",
            "A code stops working this long after it was sent. 0: only the sign-in's time limit"
                + " applies.",
            EmailOtpAuthenticator.DEFAULT_CODE_LIFESPAN),
        limit(
            EmailOtpAuthenticator.MAX_ATTEMPTS_PER_CODE_CONFIG_PROPERTY,
            "Tries per code",
            "After this many wrong tries the code is dropped and a new one must be requested. 0:"
                + " no limit.",
            EmailOtpAuthenticator.DEFAULT_MAX_ATTEMPTS_PER_CODE),
        limit(
            EmailOtpAuthenticator.MAX_CODES_PER_SIGN_IN_CONFIG_PROPERTY,
            "Codes per sign-in",
            "At most this many codes are sent in one sign-in, the first one and resends together."
                + " 0: no limit.",
            EmailOtpAuthenticator.DEFAULT_MAX_CODES_PER_SIGN_IN),
        limit(
            EmailOtpAuthenticator.MAX_FAILURES_PER_SIGN_IN_CONFIG_PROPERTY,
            "Wrong codes per sign-in",
            "After this many wrong codes in one sign-in, across all its codes, the sign-in ends."
                + " A sign-in is one browser tab's sign-in at one client; \"restart login\""
                + " continues it. 0: no limit.",
            EmailOtpAuthenticator.DEFAULT_MAX_FAILURES_PER_SIGN_IN),
        limit(
            EmailOtpAuthenticator.MAX_CODES_PER_USER_CONFIG_PROPERTY,
            "Codes per user",
            "At most this many codes are sent to one user within the window below, across all"
                + " sign-ins and cluster nodes. 0: no limit.",
            EmailOtpAuthenticator.DEFAULT_MAX_CODES_PER_USER),
        limit(
            EmailOtpAuthenticator.CODES_PER_USER_WINDOW_CONFIG_PROPERTY,
            "Codes per user window (seconds)",
            "The window for \"Codes per user\". Must be more than 0.",
            EmailOtpAuthenticator.DEFAULT_CODES_PER_USER_WINDOW),
        limit(
            EmailOtpAuthenticator.SIGN_IN_LIFESPAN_CONFIG_PROPERTY,
            "Sign-in time limit (seconds)",
            "A sign-in ends this long after it first reached this step, however active it is,"
                + " and no code works after that. Must be more than 0.",
            EmailOtpAuthenticator.DEFAULT_SIGN_IN_LIFESPAN));
  }

  /** Values that are negative, unreadable, or a window of 0 are ignored for the default (logged). */
  private static ProviderConfigProperty limit(
      String name, String label, String helpText, int defaultValue) {
    ProviderConfigProperty p = new ProviderConfigProperty();
    p.setType(ProviderConfigProperty.INTEGER_TYPE);
    p.setName(name);
    p.setLabel(label);
    p.setHelpText(helpText + " Invalid values fall back to " + defaultValue + ".");
    p.setDefaultValue(defaultValue);
    return p;
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
