package io.phasetwo.keycloak.magic.auth;

import com.google.auto.service.AutoService;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.Config;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.authentication.RequiredActionFactory;
import org.keycloak.authentication.RequiredActionProvider;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionProviderModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.models.utils.SessionExpiration;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Stops a login that authenticated before the user's credentials were reset from completing
 * afterwards.
 *
 * <p>{@code MagicLink.confirmEmailOwnership} removes what an account carried before its owner
 * proved control of the email address. A browser login that had already passed its credential
 * check at that moment is not touched by that: it waits on a required action (typically "verify
 * email"), Keycloak lets it through as soon as the email is verified, and authentication sessions
 * cannot be looked up by user. This required action closes that path. Keycloak evaluates the
 * triggers of every enabled required action each time a login is about to continue or complete, so
 * {@link #evaluateTriggers} sees the waiting login when it moves again and puts this action on its
 * authentication session; {@link #requiredActionChallenge} then fails the login. It has priority 0,
 * ahead of Keycloak's own required actions, so no other action is offered to that login first.
 *
 * <p>How a login is judged:
 *
 * <ul>
 *   <li>When it authenticated: the latest entry Keycloak itself records for every authenticator
 *       that succeeds ({@code authenticators-completed}). The time of the root authentication
 *       session is no use for this, it is renewed whenever another tab is opened in the same
 *       browser. A login without such an entry (it did not go through an authentication flow)
 *       counts from the first time this action saw it.
 *   <li>When the user was reset: a marker in {@link SingleUseObjectProvider}, written by {@link
 *       #recordReset}. It is not kept on the user, so that it works with any user storage.
 *   <li>The login that proved control of the mailbox is marked by {@link #markProven} and always
 *       passes.
 *   <li>The marker is kept for {@link #maxLoginAgeSeconds}. So that a login cannot outwait it, a
 *       login that authenticated longer ago than that is failed as well, reset or not. Keycloak
 *       would normally have expired such a login already.
 * </ul>
 *
 * <p>The action must be registered and enabled in the realm to do anything. {@link
 * #ensureRegistered} adds it the first time a passwordless login runs in a realm. An action that
 * exists but is disabled is left alone: that is the per-realm off switch.
 */
@JBossLog
@AutoService(RequiredActionFactory.class)
public class StaleLoginGuard implements RequiredActionProvider, RequiredActionFactory {

  public static final String PROVIDER_ID = "ext-magic-stale-login-guard";

  /** Ahead of Keycloak's own required actions, which start at 10. */
  static final int PRIORITY = 0;

  /** {@link Details#REASON} of the event emitted when a login is failed. */
  public static final String REASON_AUTHENTICATED_BEFORE_RESET =
      "authenticated_before_credential_reset";

  /** Auth note on the login that proved control of the mailbox; the value is the user id. */
  static final String NOTE_PROVEN = "ext-magic-mailbox-proven";

  /** Auth note: when this action first saw a login that has no completed authenticator. */
  static final String NOTE_FIRST_SEEN = "ext-magic-guard-first-seen";

  static final String RESET_KEY_PREFIX = "ext-magic:reset:";
  static final String RESET_AT = "at";

  /**
   * A login that authenticated up to this long after the reset is treated as if it had
   * authenticated before it. Covers a request that passed its credential check just before the
   * reset and reaches this action just after, and clocks that differ between nodes.
   */
  static final long RACE_MARGIN_MILLIS = 5_000;

  /** Lower bound of {@link #maxLoginAgeSeconds}. */
  static final long MIN_MAX_LOGIN_AGE_SECONDS = 12 * 60 * 60;

  // --- called from MagicLink.confirmEmailOwnership --------------------------------------------

  /** Marks the login that proved control of the user's mailbox, so that it is never failed. */
  public static void markProven(AuthenticationSessionModel authSession, UserModel user) {
    if (authSession != null) {
      authSession.setAuthNote(NOTE_PROVEN, user.getId());
    }
  }

  /** Records that what the user had until now was just removed. */
  public static void recordReset(KeycloakSession session, RealmModel realm, UserModel user) {
    session
        .getProvider(SingleUseObjectProvider.class)
        .put(
            resetKey(realm, user),
            maxLoginAgeSeconds(realm) + RACE_MARGIN_MILLIS / 1000 + 60,
            Map.of(RESET_AT, String.valueOf(Time.currentTimeMillis())));
  }

  /**
   * Registers this required action in the realm if the realm does not have it. Runs in its own
   * transaction under an id derived from the realm id, so concurrent requests, on this node or
   * another, cannot register it twice. Never fails the calling request.
   */
  public static void ensureRegistered(KeycloakSession session, RealmModel realm) {
    try {
      if (realm.getRequiredActionProviderByAlias(PROVIDER_ID) != null) {
        return;
      }
      String realmId = realm.getId();
      KeycloakModelUtils.runJobInTransaction(
          session.getKeycloakSessionFactory(),
          s -> {
            RealmModel r = s.realms().getRealm(realmId);
            if (r == null || r.getRequiredActionProviderByAlias(PROVIDER_ID) != null) {
              return;
            }
            RequiredActionProviderModel model = new RequiredActionProviderModel();
            model.setId(
                UUID.nameUUIDFromBytes(
                        (PROVIDER_ID + ":" + realmId).getBytes(StandardCharsets.UTF_8))
                    .toString());
            model.setAlias(PROVIDER_ID);
            model.setProviderId(PROVIDER_ID);
            model.setName(DISPLAY_TEXT);
            model.setEnabled(true);
            model.setDefaultAction(false);
            model.setPriority(PRIORITY);
            r.addRequiredActionProvider(model);
            log.infof("registered required action '%s' in realm '%s'", PROVIDER_ID, r.getName());
          });
    } catch (RuntimeException e) {
      // Most likely a concurrent request registered it first.
      log.debugf(e, "could not register required action '%s'", PROVIDER_ID);
    }
  }

  // --- the decision ---------------------------------------------------------------------------

  /** Longest time a login may take from authenticating to completing, in seconds. */
  static long maxLoginAgeSeconds(RealmModel realm) {
    return Math.max(SessionExpiration.getAuthSessionLifespan(realm), MIN_MAX_LOGIN_AGE_SECONDS);
  }

  /**
   * Whether the login must not complete: it authenticated before the user's reset (or within
   * {@link #RACE_MARGIN_MILLIS} after it), or longer ago than {@link #maxLoginAgeSeconds}. The
   * login that proved control of the mailbox is never stale.
   */
  static boolean isStale(
      KeycloakSession session,
      RealmModel realm,
      UserModel user,
      AuthenticationSessionModel authSession) {
    if (user == null || user.getId().equals(authSession.getAuthNote(NOTE_PROVEN))) {
      return false;
    }
    long now = Time.currentTimeMillis();
    long authenticatedAt = authenticatedAt(authSession, now);
    if (now - authenticatedAt > maxLoginAgeSeconds(realm) * 1000) {
      return true;
    }
    Map<String, String> reset =
        session.getProvider(SingleUseObjectProvider.class).get(resetKey(realm, user));
    if (reset == null || reset.get(RESET_AT) == null) {
      return false;
    }
    try {
      return authenticatedAt <= Long.parseLong(reset.get(RESET_AT)) + RACE_MARGIN_MILLIS;
    } catch (NumberFormatException e) {
      return true;
    }
  }

  /**
   * When the login authenticated, in epoch milliseconds: the latest authenticator Keycloak recorded
   * as completed, otherwise the first time this action saw the login, which is recorded now if it
   * was not before.
   */
  private static long authenticatedAt(AuthenticationSessionModel authSession, long now) {
    String completed = authSession.getUserSessionNotes().get(Constants.AUTHENTICATORS_COMPLETED);
    if (completed != null) {
      try {
        Integer latest =
            AuthenticatorUtils.parseCompletedExecutions(completed).values().stream()
                .max(Integer::compare)
                .orElse(null);
        if (latest != null) {
          return latest * 1000L;
        }
      } catch (RuntimeException e) {
        log.debugf(e, "unreadable %s note", Constants.AUTHENTICATORS_COMPLETED);
      }
    }
    String firstSeen = authSession.getAuthNote(NOTE_FIRST_SEEN);
    if (firstSeen != null) {
      try {
        return Long.parseLong(firstSeen);
      } catch (NumberFormatException e) {
        return 0;
      }
    }
    authSession.setAuthNote(NOTE_FIRST_SEEN, String.valueOf(now));
    return now;
  }

  /** The user id is not used as it is: the ids of federated users contain external input. */
  private static String resetKey(RealmModel realm, UserModel user) {
    return RESET_KEY_PREFIX
        + UUID.nameUUIDFromBytes(
            (realm.getId() + ":" + user.getId()).getBytes(StandardCharsets.UTF_8));
  }

  // --- RequiredActionProvider -----------------------------------------------------------------

  @Override
  public void evaluateTriggers(RequiredActionContext context) {
    if (isStale(
        context.getSession(),
        context.getRealm(),
        context.getUser(),
        context.getAuthenticationSession())) {
      // On the authentication session, never on the user: only this login is affected.
      context.getAuthenticationSession().addRequiredAction(PROVIDER_ID);
    }
  }

  @Override
  public void requiredActionChallenge(RequiredActionContext context) {
    if (!isStale(
        context.getSession(),
        context.getRealm(),
        context.getUser(),
        context.getAuthenticationSession())) {
      // Not put here by evaluateTriggers, for example assigned to a user by hand: nothing to do.
      context.success();
      return;
    }
    reject(context);
  }

  @Override
  public void processAction(RequiredActionContext context) {
    // There is no form to submit.
    reject(context);
  }

  private static void reject(RequiredActionContext context) {
    log.warnf(
        "Rejected a login of user %s that authenticated before the user's credentials were reset"
            + " (or too long ago)",
        context.getUser().getId());
    context
        .getEvent()
        .clone()
        .event(EventType.LOGIN_ERROR)
        .user(context.getUser())
        .detail(Details.REASON, REASON_AUTHENTICATED_BEFORE_RESET)
        .error(Errors.SESSION_EXPIRED);
    // Sends the browser back to the client with an error and removes this login.
    context.failure();
  }

  // --- RequiredActionFactory ------------------------------------------------------------------

  private static final String DISPLAY_TEXT = "Reject logins from before a credential reset";

  @Override
  public String getDisplayText() {
    return DISPLAY_TEXT;
  }

  @Override
  public RequiredActionProvider create(KeycloakSession session) {
    return this;
  }

  @Override
  public String getId() {
    return PROVIDER_ID;
  }

  @Override
  public void init(Config.Scope config) {}

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}
}
