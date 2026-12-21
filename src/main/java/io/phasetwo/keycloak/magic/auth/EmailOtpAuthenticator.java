package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.RESET_CREDENTIALS_ON_VERIFY_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.util.Authenticators.is;

import com.google.common.collect.ImmutableList;
import io.phasetwo.keycloak.magic.MagicLink;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

@JBossLog
public class EmailOtpAuthenticator implements Authenticator {

  public static final String USER_AUTH_NOTE_OTP_CODE = "user-auth-note-otp-code";
  public static final String FORM_PARAM_OTP_CODE = "otp";
  public static final String USER_AUTH_NOTE_OTP_ATTEMPTS = "user-auth-note-otp-attempts";
  public static final String MAX_OTP_ATTEMPTS_CONFIG_PROPERTY = "ext-magic-otp-max-attempts";
  public static final int DEFAULT_MAX_OTP_ATTEMPTS = 3;

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    if (MagicLink.isPassive(context)) {
      log.debug("Passive request, not sending an OTP email");
      context.challenge(
          context.form().setExecution(context.getExecution().getId()).createForm("otp-form.ftl"));
      return;
    }
    challenge(context, null, false);
  }

  private void challenge(
      AuthenticationFlowContext context, FormMessage errorMessage, boolean triggerBruteForce) {
    var email = MagicLink.getAttemptedUsername(context);
    sendOtp(context, email);

    LoginFormsProvider form = context.form().setExecution(context.getExecution().getId());
    if (errorMessage != null) {
      form.setErrors(ImmutableList.of(errorMessage));
    }

    Response response = form.createForm("otp-form.ftl");

    if (triggerBruteForce) {
      context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, response);
      return;
    }

    if (errorMessage != null) {
      context.forceChallenge(response);
      return;
    }

    context.challenge(response);
  }

  private void sendOtp(AuthenticationFlowContext context, String email) {
    if (context.getAuthenticationSession().getAuthNote(USER_AUTH_NOTE_OTP_CODE) != null) {
      log.debugf("Skipping sending OTP email to %s because auth note isn't empty", email);
      return;
    }

    String code = SecretGenerator.getInstance().randomString(6, SecretGenerator.DIGITS);
    EventBuilder event = context.newEvent();

    UserModel user = context.getUser();
    if (user == null) {
      user =
          MagicLink.getOrCreate(
              context.getSession(),
              context.getRealm(),
              email,
              // create users only for valid email addresses, not for any input in the form
              isForceCreate(context, false) && MagicLink.isValidEmail(email),
              false,
              false,
              MagicLink.registerEvent(event, EMAIL_OTP));

      if (user == null) {
        log.infof("User with email %s not found.", email);
        return;
      }

      context.setUser(user);
    }

    boolean sent =
        MagicLink.sendOtpEmail(
            context.getSession(), user, code, isEmailSubjectWithCode(context, false));
    if (sent) {
      log.debugf("Sent OTP code %s to email %s", code, context.getUser().getEmail());
      context.getAuthenticationSession().setAuthNote(USER_AUTH_NOTE_OTP_CODE, code);
    }
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    log.debug("EmailOtpAuthenticator.action");

    UserModel user = context.getUser();
    // user may be null when the flow forwards unknown usernames here to avoid user enumeration.
    // getDisabledByBruteForceEventError() dereferences the user, so only check it when we have one.
    if (user != null) {
      String bruteForceError = AuthenticatorUtils.getDisabledByBruteForceEventError(context, user);
      if (bruteForceError != null) {
        context.getEvent().user(user);
        context.getEvent().error(bruteForceError);
        challenge(context, new FormMessage(disabledByBruteForceError(bruteForceError)), false);
        return;
      }
    }

    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
    if (formData.containsKey("resend")) {
      // A freshly issued code deserves a fresh attempt budget.
      authSession.removeAuthNote(USER_AUTH_NOTE_OTP_CODE);
      authSession.removeAuthNote(USER_AUTH_NOTE_OTP_ATTEMPTS);
      challenge(context, null, false);
      return;
    }

    // Cap the number of guesses per issued code. The code is a fixed 6-digit number, so without a
    // cap it can be brute forced within its lifetime. Keycloak's own brute-force detection already
    // caps wrong OTP guesses when it is enabled on the realm (the factory reports the "otp"
    // category
    // so failures are counted), so this per-session cap is the safety net for the default case
    // where
    // realm brute force is off.
    int maxAttempts = context.getRealm().isBruteForceProtected() ? 0 : getMaxAttempts(context);
    int attempts = parseAttempts(authSession.getAuthNote(USER_AUTH_NOTE_OTP_ATTEMPTS));
    if (maxAttempts > 0 && attempts >= maxAttempts) {
      // An earlier run of wrong guesses already burned the issued code.
      failTooManyAttempts(context, user);
      return;
    }

    String code = formData.getFirst(FORM_PARAM_OTP_CODE);
    log.debugf("Got %s for OTP code in form", code);
    if (code != null && code.equals(authSession.getAuthNote(USER_AUTH_NOTE_OTP_CODE))) {
      authSession.removeAuthNote(USER_AUTH_NOTE_OTP_CODE);
      authSession.removeAuthNote(USER_AUTH_NOTE_OTP_ATTEMPTS);
      MagicLink.confirmEmailOwnership(
          context.getSession(),
          context.getRealm(),
          authSession.getAuthenticatedUser(),
          context.getEvent(),
          authSession,
          is(context, RESET_CREDENTIALS_ON_VERIFY_CONFIG_PROPERTY, true));
      context.success();
      return;
    }

    attempts++;
    authSession.setAuthNote(USER_AUTH_NOTE_OTP_ATTEMPTS, String.valueOf(attempts));
    context.getEvent().user(user).event(EventType.LOGIN_ERROR).error(Errors.INVALID_CODE);

    if (maxAttempts > 0 && attempts >= maxAttempts) {
      // Burn the issued code so it can never be used again, and stop the flow.
      authSession.removeAuthNote(USER_AUTH_NOTE_OTP_CODE);
      failTooManyAttempts(context, user);
      return;
    }

    challenge(context, new FormMessage(Messages.INVALID_ACCESS_CODE), true);
  }

  private void failTooManyAttempts(AuthenticationFlowContext context, UserModel user) {
    if (user != null) {
      context.getEvent().user(user);
    }
    context.getEvent().event(EventType.LOGIN_ERROR).error(Errors.INVALID_CODE);
    Response response =
        context
            .form()
            .setExecution(context.getExecution().getId())
            .setError(EmailOtpMessages.TOO_MANY_OTP_ATTEMPTS)
            .createErrorPage(Response.Status.FORBIDDEN);
    context.failureChallenge(AuthenticationFlowError.INVALID_CREDENTIALS, response);
  }

  private int getMaxAttempts(AuthenticationFlowContext context) {
    AuthenticatorConfigModel config = context.getAuthenticatorConfig();
    if (config != null && config.getConfig() != null) {
      String v = config.getConfig().get(MAX_OTP_ATTEMPTS_CONFIG_PROPERTY);
      if (v != null && !v.trim().isEmpty()) {
        try {
          return Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
          log.warnf(
              "Invalid %s value '%s'; using default %d",
              MAX_OTP_ATTEMPTS_CONFIG_PROPERTY, v, DEFAULT_MAX_OTP_ATTEMPTS);
        }
      }
    }
    return DEFAULT_MAX_OTP_ATTEMPTS;
  }

  private static int parseAttempts(String value) {
    if (value == null) return 0;
    try {
      return Integer.parseInt(value.trim());
    } catch (NumberFormatException e) {
      return 0;
    }
  }

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return true;
  }

  @Override
  public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

  @Override
  public void close() {}

  protected String disabledByBruteForceError(String error) {
    if (Errors.USER_TEMPORARILY_DISABLED.equals(error)) {
      return EmailOtpMessages.ACCOUNT_TEMPORARILY_DISABLED_EMAIL_OTP;
    }
    return EmailOtpMessages.ACCOUNT_PERMANENTLY_DISABLED_EMAIL_OTP;
  }

  private boolean isForceCreate(AuthenticationFlowContext context, boolean defaultValue) {
    return is(context, CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, defaultValue);
  }

  private boolean isEmailSubjectWithCode(AuthenticationFlowContext context, boolean defaultValue) {
    return is(context, EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY, defaultValue);
  }
}
