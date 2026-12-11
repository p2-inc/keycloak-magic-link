package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP;
import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.util.Authenticators.is;

import com.google.common.collect.ImmutableList;
import io.phasetwo.keycloak.magic.MagicLink;
import io.phasetwo.keycloak.magic.auth.util.Authenticators;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;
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
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Sign-in with a code sent by email.
 *
 * <p>Limits, each configurable on the execution:
 *
 * <ul>
 *   <li>a code expires {@code code-lifespan} seconds after it was sent, and works once;
 *   <li>a code is dropped after {@code max-attempts-per-code} tries;
 *   <li>at most {@code max-codes-per-sign-in} codes are sent in one sign-in (the first code and
 *       every resend count);
 *   <li>after {@code max-failures-per-sign-in} code submissions without success the sign-in ends:
 *       no further code is accepted or sent, and the person starts again;
 *   <li>at most {@code max-codes-per-user} codes are sent to one user in {@code
 *       codes-per-user-window} seconds, across all sign-ins. When this limit is reached the form
 *       looks the same as after a send, so it doesn't tell whether an account exists.
 *   <li>a sign-in ends {@code sign-in-lifespan} seconds after it first reached this step, however
 *       active it is.
 * </ul>
 *
 * <p>0 turns a limit off; a negative value, or a window of 0 with a per-user limit, is invalid and
 * the default is used instead (logged). Every limit is counted in {@link SingleUseObjectProvider},
 * whose putIfAbsent is atomic across the cluster: each send, each code submission and the use of a
 * code first takes a slot there, so concurrent requests, on any node, can't exceed a limit or use a
 * code twice. A sign-in is one authentication session (one browser tab's sign-in at one client),
 * named by a hash of its ids, so every request of it counts in the same place; "restart login"
 * continues it. Its counts are kept until after its time limit, which is tied to the
 * authentication session itself.
 */
@JBossLog
public class EmailOtpAuthenticator implements Authenticator {

  public static final String USER_AUTH_NOTE_OTP_CODE = "user-auth-note-otp-code";
  public static final String AUTH_NOTE_OTP_CODE_ID = "user-auth-note-otp-code-id";
  public static final String CLIENT_NOTE_OTP_STARTED_AT = "ext-email-otp-started-at";
  public static final String AUTH_NOTE_OTP_CODE_EXPIRES = "user-auth-note-otp-code-expires";
  public static final String AUTH_NOTE_OTP_STARTED = "user-auth-note-otp-started";
  public static final String FORM_PARAM_OTP_CODE = "otp";

  public static final String CODE_LIFESPAN_CONFIG_PROPERTY = "code-lifespan";
  public static final String MAX_ATTEMPTS_PER_CODE_CONFIG_PROPERTY = "max-attempts-per-code";
  public static final String MAX_CODES_PER_SIGN_IN_CONFIG_PROPERTY = "max-codes-per-sign-in";
  public static final String MAX_FAILURES_PER_SIGN_IN_CONFIG_PROPERTY = "max-failures-per-sign-in";
  public static final String MAX_CODES_PER_USER_CONFIG_PROPERTY = "max-codes-per-user";
  public static final String CODES_PER_USER_WINDOW_CONFIG_PROPERTY = "codes-per-user-window";
  public static final String SIGN_IN_LIFESPAN_CONFIG_PROPERTY = "sign-in-lifespan";

  public static final int DEFAULT_CODE_LIFESPAN = 600;
  public static final int DEFAULT_MAX_ATTEMPTS_PER_CODE = 5;
  public static final int DEFAULT_MAX_CODES_PER_SIGN_IN = 3;
  public static final int DEFAULT_MAX_FAILURES_PER_SIGN_IN = 8;
  public static final int DEFAULT_MAX_CODES_PER_USER = 3;
  public static final int DEFAULT_CODES_PER_USER_WINDOW = 900;
  public static final int DEFAULT_SIGN_IN_LIFESPAN = 1800;

  static final String KEY_PREFIX = "ext-email-otp:";

  /** Event error when the per-user limit stops a send. */
  public static final String EMAIL_OTP_CODES_PER_USER_ERROR = "email_otp_codes_per_user";

  /** Event error for a code submitted when no code is current (used, expired, dropped). */
  public static final String EMAIL_OTP_NO_CODE_ERROR = "email_otp_no_code";

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    if (signInExpired(context)) {
      dropCode(authSession);
      context.forceChallenge(endedPage(context, EmailOtpMessages.EMAIL_OTP_SIGN_IN_EXPIRED));
      return;
    }
    if (signInEnded(context)) {
      context.forceChallenge(signInEndedPage(context));
      return;
    }
    if (authSession.getAuthNote(AUTH_NOTE_OTP_STARTED) == null) {
      // First visit, or after "restart login": send a code. A reload shows the form again; a new
      // code needs "resend".
      authSession.setAuthNote(AUTH_NOTE_OTP_STARTED, "true");
      sendOtp(context);
    }
    context.challenge(form(context, null));
  }

  /**
   * Sends a new code if the limits allow; a sent code replaces the current one. Returns false only
   * when the per-sign-in limit refused it; an unknown address or the per-user limit look like a
   * send.
   */
  private boolean sendOtp(AuthenticationFlowContext context) {
    int maxPerSignIn =
        limit(context, MAX_CODES_PER_SIGN_IN_CONFIG_PROPERTY, DEFAULT_MAX_CODES_PER_SIGN_IN);
    // Taken whether or not a mail goes out (unknown address, per-user limit), so the limit
    // behaves the same for every address.
    if (!takeSlot(context, signInKey(context, "send"), maxPerSignIn, keyLifespan(context))) {
      log.debugf("No more codes for this sign-in");
      return false;
    }

    String email = MagicLink.getAttemptedUsername(context);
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
        return true;
      }

      context.setUser(user);
    }

    int maxPerUser = limit(context, MAX_CODES_PER_USER_CONFIG_PROPERTY, DEFAULT_MAX_CODES_PER_USER);
    int window =
        positive(context, CODES_PER_USER_WINDOW_CONFIG_PROPERTY, DEFAULT_CODES_PER_USER_WINDOW);
    String userKey = KEY_PREFIX + "user:" + context.getRealm().getId() + ":" + user.getId();
    // One slot per send, each expiring one window after it was taken: a sliding window.
    if (!takeSlot(context, userKey, maxPerUser, window)) {
      log.infof("Not sending an email code to user %s: too many codes sent recently", user.getId());
      context
          .newEvent()
          .event(EventType.LOGIN_ERROR)
          .user(user)
          .error(EMAIL_OTP_CODES_PER_USER_ERROR);
      return true;
    }

    String code = SecretGenerator.getInstance().randomString(6, SecretGenerator.DIGITS);
    boolean ok =
        MagicLink.sendOtpEmail(
            context.getSession(), user, code, isEmailSubjectWithCode(context, false));
    if (ok) {
      log.debugf("Sent OTP code to email %s", user.getEmail());
      AuthenticationSessionModel authSession = context.getAuthenticationSession();
      authSession.setAuthNote(USER_AUTH_NOTE_OTP_CODE, code);
      authSession.setAuthNote(AUTH_NOTE_OTP_CODE_ID, SecretGenerator.getInstance().randomString());
      int lifespan = limit(context, CODE_LIFESPAN_CONFIG_PROPERTY, DEFAULT_CODE_LIFESPAN);
      if (lifespan > 0) {
        authSession.setAuthNote(
            AUTH_NOTE_OTP_CODE_EXPIRES, Long.toString(nowSeconds() + (long) lifespan));
      } else {
        authSession.removeAuthNote(AUTH_NOTE_OTP_CODE_EXPIRES);
      }
    }
    return true;
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    log.debug("EmailOtpAuthenticator.action");
    AuthenticationSessionModel authSession = context.getAuthenticationSession();

    if (signInExpired(context)) {
      dropCode(authSession);
      context.forceChallenge(endedPage(context, EmailOtpMessages.EMAIL_OTP_SIGN_IN_EXPIRED));
      return;
    }
    if (authSession.getAuthNote(AUTH_NOTE_OTP_STARTED) == null || signInEnded(context)) {
      context.forceChallenge(signInEndedPage(context));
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
        context.forceChallenge(
            form(context, new FormMessage(disabledByBruteForceError(bruteForceError))));
        return;
      }
    }

    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
    if (formData.containsKey("resend")) {
      if (sendOtp(context)) {
        context.challenge(form(context, null));
      } else {
        context.forceChallenge(
            form(context, new FormMessage(EmailOtpMessages.EMAIL_OTP_NO_MORE_CODES)));
      }
      return;
    }

    // Every submission takes one of the sign-in's tries first; the last one ends the sign-in.
    int maxFailures =
        limit(context, MAX_FAILURES_PER_SIGN_IN_CONFIG_PROPERTY, DEFAULT_MAX_FAILURES_PER_SIGN_IN);
    if (!takeSlot(context, signInKey(context, "try"), maxFailures, keyLifespan(context))) {
      context.forceChallenge(signInEndedPage(context));
      return;
    }

    String code = formData.getFirst(FORM_PARAM_OTP_CODE);
    String expected = authSession.getAuthNote(USER_AUTH_NOTE_OTP_CODE);
    String codeId = authSession.getAuthNote(AUTH_NOTE_OTP_CODE_ID);
    if (expected == null || codeId == null) {
      wrong(context, user, EMAIL_OTP_NO_CODE_ERROR, Messages.INVALID_ACCESS_CODE);
      return;
    }
    if (isExpired(authSession)) {
      dropCode(authSession);
      wrong(context, user, Errors.EXPIRED_CODE, EmailOtpMessages.EMAIL_OTP_CODE_EXPIRED);
      return;
    }
    // Each try at this code takes one of its slots before the comparison, so no more than
    // max-attempts-per-code comparisons are ever made against one code.
    int maxPerCode =
        limit(context, MAX_ATTEMPTS_PER_CODE_CONFIG_PROPERTY, DEFAULT_MAX_ATTEMPTS_PER_CODE);
    String codeKey = KEY_PREFIX + "code:" + codeId;
    if (!takeSlot(context, codeKey + ":try", maxPerCode, keyLifespan(context))) {
      dropCode(authSession);
      wrong(context, user, EMAIL_OTP_NO_CODE_ERROR, EmailOtpMessages.EMAIL_OTP_CODE_USED_UP);
      return;
    }

    if (code != null && constantTimeEquals(code.trim(), expected)) {
      // Single use, across concurrent requests on any node.
      if (singleUse(context).putIfAbsent(codeKey + ":used", keyLifespan(context))) {
        dropCode(authSession);
        authSession.getAuthenticatedUser().setEmailVerified(true);
        context.success();
        return;
      }
      wrong(context, user, EMAIL_OTP_NO_CODE_ERROR, Messages.INVALID_ACCESS_CODE);
      return;
    }

    boolean lastForCode =
        maxPerCode > 0 && singleUse(context).contains(slotKey(codeKey + ":try", maxPerCode - 1));
    if (lastForCode) {
      dropCode(authSession);
    }
    wrong(
        context,
        user,
        Errors.INVALID_CODE,
        lastForCode ? EmailOtpMessages.EMAIL_OTP_CODE_USED_UP : Messages.INVALID_ACCESS_CODE);
  }

  /** A failed submission: counts for brute force; ends the sign-in if it took the last try. */
  private void wrong(
      AuthenticationFlowContext context, UserModel user, String error, String message) {
    context.getEvent().user(user).event(EventType.LOGIN_ERROR).error(error);
    if (signInEnded(context)) {
      dropCode(context.getAuthenticationSession());
      context.failureChallenge(
          AuthenticationFlowError.INVALID_CREDENTIALS, signInEndedPage(context));
      return;
    }
    context.failureChallenge(
        AuthenticationFlowError.INVALID_CREDENTIALS, form(context, new FormMessage(message)));
  }

  /** The sign-in has used its last try. */
  private boolean signInEnded(AuthenticationFlowContext context) {
    int maxFailures =
        limit(context, MAX_FAILURES_PER_SIGN_IN_CONFIG_PROPERTY, DEFAULT_MAX_FAILURES_PER_SIGN_IN);
    return maxFailures > 0
        && singleUse(context).contains(slotKey(signInKey(context, "try"), maxFailures - 1));
  }

  /**
   * Takes the first free of {@code max} slots under {@code key}; false when all are taken. Slots
   * are only ever taken in order, so the last slot being taken means all are. max 0: no limit.
   */
  private static boolean takeSlot(
      AuthenticationFlowContext context, String key, int max, int lifespanSeconds) {
    if (max <= 0) return true;
    SingleUseObjectProvider singleUse = singleUse(context);
    for (int slot = 0; slot < max; slot++) {
      if (singleUse.putIfAbsent(slotKey(key, slot), lifespanSeconds)) {
        return true;
      }
    }
    return false;
  }

  private static String slotKey(String key, int slot) {
    return key + ":" + slot;
  }

  /**
   * The sign-in's name in the store: a hash of its authentication session's ids, the same for
   * every request of it on any node, so concurrent first requests count in the same place.
   */
  private static String signInKey(AuthenticationFlowContext context, String what) {
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    String ids = authSession.getParentSession().getId() + "/" + authSession.getTabId();
    try {
      byte[] hash =
          MessageDigest.getInstance("SHA-256").digest(ids.getBytes(StandardCharsets.UTF_8));
      return KEY_PREFIX
          + "sign-in:"
          + Base64.getUrlEncoder().withoutPadding().encodeToString(hash)
          + ":"
          + what;
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Whether the sign-in has run out of time. Its start is a client note of the authentication
   * session, set when this step first sees it: unlike auth notes, "restart login" keeps it, and it
   * lives exactly as long as the sign-in does, whatever keeps the browser's other tabs (the same
   * parent session) active. Simultaneous first requests may each set it; they differ by
   * milliseconds.
   */
  private boolean signInExpired(AuthenticationFlowContext context) {
    AuthenticationSessionModel authSession = context.getAuthenticationSession();
    long now = nowSeconds();
    String startedAt = authSession.getClientNote(CLIENT_NOTE_OTP_STARTED_AT);
    if (startedAt == null) {
      authSession.setClientNote(CLIENT_NOTE_OTP_STARTED_AT, Long.toString(now));
      return false;
    }
    long start;
    try {
      start = Long.parseLong(startedAt);
    } catch (NumberFormatException e) {
      return true;
    }
    return now
        > start + positive(context, SIGN_IN_LIFESPAN_CONFIG_PROPERTY, DEFAULT_SIGN_IN_LIFESPAN);
  }

  /**
   * The sign-in's and its codes' slots: a slot is only taken before the sign-in's time is up, so
   * this keeps every slot until after then; no code works after it.
   */
  private static int keyLifespan(AuthenticationFlowContext context) {
    return positive(context, SIGN_IN_LIFESPAN_CONFIG_PROPERTY, DEFAULT_SIGN_IN_LIFESPAN) + 60;
  }

  private static SingleUseObjectProvider singleUse(AuthenticationFlowContext context) {
    return context.getSession().getProvider(SingleUseObjectProvider.class);
  }

  private Response form(AuthenticationFlowContext context, FormMessage errorMessage) {
    LoginFormsProvider form = context.form().setExecution(context.getExecution().getId());
    if (errorMessage != null) {
      form.setErrors(ImmutableList.of(errorMessage));
    }
    return form.createForm("otp-form.ftl");
  }

  private Response signInEndedPage(AuthenticationFlowContext context) {
    return endedPage(context, EmailOtpMessages.EMAIL_OTP_TOO_MANY_FAILURES);
  }

  private Response endedPage(AuthenticationFlowContext context, String message) {
    return context.form().setError(message).createErrorPage(Response.Status.BAD_REQUEST);
  }

  private static void dropCode(AuthenticationSessionModel authSession) {
    authSession.removeAuthNote(USER_AUTH_NOTE_OTP_CODE);
    authSession.removeAuthNote(AUTH_NOTE_OTP_CODE_ID);
    authSession.removeAuthNote(AUTH_NOTE_OTP_CODE_EXPIRES);
  }

  private static boolean isExpired(AuthenticationSessionModel authSession) {
    String expires = authSession.getAuthNote(AUTH_NOTE_OTP_CODE_EXPIRES);
    if (expires == null) return false;
    try {
      return nowSeconds() > Long.parseLong(expires);
    } catch (NumberFormatException e) {
      return true;
    }
  }

  private static long nowSeconds() {
    return Time.currentTimeMillis() / 1000;
  }

  private static boolean constantTimeEquals(String a, String b) {
    return MessageDigest.isEqual(
        a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  /** A limit: 0 turns it off; a negative or unreadable value falls back to the default. */
  private static int limit(AuthenticationFlowContext context, String name, int defaultValue) {
    String v = Authenticators.get(context, name, null);
    if (v == null) return defaultValue;
    try {
      int n = Integer.parseInt(v);
      if (n >= 0) return n;
    } catch (NumberFormatException e) {
      // fall through
    }
    log.warnf("Ignoring %s=%s: not a number of 0 or more; using %d", name, v, defaultValue);
    return defaultValue;
  }

  /** A duration that must be positive (a window); anything else falls back to the default. */
  private static int positive(AuthenticationFlowContext context, String name, int defaultValue) {
    String v = Authenticators.get(context, name, null);
    if (v == null) return defaultValue;
    try {
      int n = Integer.parseInt(v);
      if (n > 0) return n;
    } catch (NumberFormatException e) {
      // fall through
    }
    log.warnf("Ignoring %s=%s: must be more than 0; using %d", name, v, defaultValue);
    return defaultValue;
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
