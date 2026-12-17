package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP_SHOW_CANCEL_CONFIG_PROPERTY;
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
import org.keycloak.common.util.Time;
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

  /** Time (epoch seconds) of the last OTP email send attempt in this authentication session. */
  public static final String USER_AUTH_NOTE_OTP_SENT_AT = "user-auth-note-otp-sent-at";

  /** Number of resends performed in this authentication session. */
  public static final String USER_AUTH_NOTE_OTP_RESENDS = "user-auth-note-otp-resends";

  public static final String RESEND_COOLDOWN_CONFIG_PROPERTY = "ext-magic-otp-resend-cooldown";
  public static final int DEFAULT_RESEND_COOLDOWN_SECONDS = 30;
  public static final String MAX_RESENDS_CONFIG_PROPERTY = "ext-magic-otp-max-resends";
  public static final int DEFAULT_MAX_RESENDS = 3;
  public static final String FORM_PARAM_RESEND = "resend";
  public static final String FORM_PARAM_CANCEL = "cancel";
  public static final String FORM_ATTRIBUTE_SHOW_CANCEL = "showCancel";

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    if (MagicLink.isPassive(context)) {
      log.debug("Passive request, not sending an OTP email");
      context.challenge(otpForm(context).createForm("otp-form.ftl"));
      return;
    }
    // Send only once per authentication session from here. Re-running authenticate() (a page
    // refresh, or coming back to this step) must not be a way around the resend limits below.
    if (context.getAuthenticationSession().getAuthNote(USER_AUTH_NOTE_OTP_SENT_AT) == null) {
      sendOtp(context);
    }
    challenge(context, null, false);
  }

  private void challenge(
      AuthenticationFlowContext context, FormMessage errorMessage, boolean triggerBruteForce) {
    LoginFormsProvider form = otpForm(context);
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

  private LoginFormsProvider otpForm(AuthenticationFlowContext context) {
    return context
        .form()
        .setExecution(context.getExecution().getId())
        .setAttribute(FORM_ATTRIBUTE_SHOW_CANCEL, isShowCancel(context));
  }

  private void sendOtp(AuthenticationFlowContext context) {
    String email = MagicLink.getAttemptedUsername(context);
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    if (authSession.getAuthNote(USER_AUTH_NOTE_OTP_CODE) != null) {
      log.debugf("Skipping sending OTP email to %s because auth note isn't empty", email);
      return;
    }
    // Record every send attempt, also for unknown users (nothing is sent to them), so the resend
    // limits behave the same whether or not the account exists.
    authSession.setAuthNote(USER_AUTH_NOTE_OTP_SENT_AT, String.valueOf(Time.currentTime()));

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

    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
    // Checked before the brute-force check, so a locked-out user can still back out. Only honored
    // when the button is enabled.
    if (formData.containsKey(FORM_PARAM_CANCEL) && isShowCancel(context)) {
      context.cancelLogin(); // logs REJECTED_BY_USER, redirects with error=access_denied
      return;
    }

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
    if (formData.containsKey(FORM_PARAM_RESEND)) {
      resend(context);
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
    int attempts = parseIntNote(authSession.getAuthNote(USER_AUTH_NOTE_OTP_ATTEMPTS));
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
      authSession.removeAuthNote(USER_AUTH_NOTE_OTP_SENT_AT);
      authSession.removeAuthNote(USER_AUTH_NOTE_OTP_RESENDS);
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

  /**
   * Issues a new code, within limits: at most {@code ext-magic-otp-max-resends} resends per
   * authentication session, and not sooner than {@code ext-magic-otp-resend-cooldown} seconds after
   * the previous send. A refused resend keeps the outstanding code and its remaining guesses.
   *
   * <p>A new code starts with a fresh per-code guess budget, so capping the resends also caps the
   * guesses one authentication session can make: at most {@code max attempts x (1 + max resends)}.
   */
  private void resend(AuthenticationFlowContext context) {
    AuthenticationSessionModel authSession = context.getAuthenticationSession();

    int maxResends = getIntConfig(context, MAX_RESENDS_CONFIG_PROPERTY, DEFAULT_MAX_RESENDS);
    int resends = parseIntNote(authSession.getAuthNote(USER_AUTH_NOTE_OTP_RESENDS));
    if (resends >= maxResends) {
      log.debugf("Refusing OTP resend: %d of %d resends used", resends, maxResends);
      challenge(context, new FormMessage(EmailOtpMessages.TOO_MANY_RESENDS), false);
      return;
    }

    int cooldown =
        getIntConfig(context, RESEND_COOLDOWN_CONFIG_PROPERTY, DEFAULT_RESEND_COOLDOWN_SECONDS);
    String sentAt = authSession.getAuthNote(USER_AUTH_NOTE_OTP_SENT_AT);
    if (sentAt != null && cooldown > 0) {
      int wait = parseIntNote(sentAt) + cooldown - Time.currentTime();
      if (wait > 0) {
        log.debugf("Refusing OTP resend: cooldown active for %d more seconds", wait);
        challenge(context, new FormMessage(null, EmailOtpMessages.RESEND_COOLDOWN, wait), false);
        return;
      }
    }

    authSession.setAuthNote(USER_AUTH_NOTE_OTP_RESENDS, String.valueOf(resends + 1));
    authSession.removeAuthNote(USER_AUTH_NOTE_OTP_CODE);
    authSession.removeAuthNote(USER_AUTH_NOTE_OTP_ATTEMPTS);
    sendOtp(context);
    challenge(context, null, false);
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
    return getIntConfig(context, MAX_OTP_ATTEMPTS_CONFIG_PROPERTY, DEFAULT_MAX_OTP_ATTEMPTS);
  }

  /** Reads a non-negative integer from the authenticator config; a negative value counts as 0. */
  private static int getIntConfig(
      AuthenticationFlowContext context, String property, int defaultValue) {
    AuthenticatorConfigModel config = context.getAuthenticatorConfig();
    if (config != null && config.getConfig() != null) {
      String v = config.getConfig().get(property);
      if (v != null && !v.trim().isEmpty()) {
        try {
          return Math.max(0, Integer.parseInt(v.trim()));
        } catch (NumberFormatException e) {
          log.warnf("Invalid %s value '%s'; using default %d", property, v, defaultValue);
        }
      }
    }
    return defaultValue;
  }

  private static int parseIntNote(String value) {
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

  private boolean isShowCancel(AuthenticationFlowContext context) {
    return is(context, EMAIL_OTP_SHOW_CANCEL_CONFIG_PROPERTY, false);
  }
}
