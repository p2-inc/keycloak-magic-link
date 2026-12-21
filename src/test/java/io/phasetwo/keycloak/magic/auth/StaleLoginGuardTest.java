package io.phasetwo.keycloak.magic.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.RequiredActionContext;
import org.keycloak.events.EventBuilder;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Which logins {@link StaleLoginGuard} lets complete. */
class StaleLoginGuardTest {

  private final KeycloakSession session = mock(KeycloakSession.class);
  private final RealmModel realm = mock(RealmModel.class);
  private final UserModel user = mock(UserModel.class);
  private final AuthenticationSessionModel login = mock(AuthenticationSessionModel.class);
  private final Map<String, String> authNotes = new HashMap<>();
  private final Map<String, String> userSessionNotes = new HashMap<>();

  @BeforeEach
  void setUp() {
    when(session.getProvider(SingleUseObjectProvider.class))
        .thenReturn(new LoginTokenFlowFixture.InMemorySingleUseObjects());
    when(realm.getId()).thenReturn("realm-id");
    when(realm.getAccessCodeLifespanLogin()).thenReturn(1800);
    when(user.getId()).thenReturn("user-id");
    when(login.getUserSessionNotes()).thenReturn(userSessionNotes);
    when(login.getAuthNote(anyString())).thenAnswer(call -> authNotes.get(call.getArgument(0)));
    doAnswer(call -> authNotes.put(call.getArgument(0), call.getArgument(1)))
        .when(login)
        .setAuthNote(anyString(), any());
  }

  /** Keycloak's own record of an authenticator that succeeded the given seconds ago. */
  private void authenticatedSecondsAgo(long seconds) {
    long at = System.currentTimeMillis() / 1000 - seconds;
    userSessionNotes.put(Constants.AUTHENTICATORS_COMPLETED, "{\"execution-id\":" + at + "}");
  }

  private boolean stale() {
    return StaleLoginGuard.isStale(session, realm, user, login);
  }

  @Test
  void aLoginOfAUserThatWasNeverResetPasses() {
    authenticatedSecondsAgo(60);

    assertFalse(stale());
  }

  @Test
  void aLoginThatAuthenticatedBeforeTheResetIsStale() {
    authenticatedSecondsAgo(60);
    StaleLoginGuard.recordReset(session, realm, user);

    assertTrue(stale());
  }

  @Test
  void aLoginThatAuthenticatedAfterTheResetPasses() {
    StaleLoginGuard.recordReset(session, realm, user);
    authenticatedSecondsAgo(-60);

    assertFalse(stale());
  }

  @Test
  void aLoginThatAuthenticatedRightAfterTheResetIsStale() {
    StaleLoginGuard.recordReset(session, realm, user);
    authenticatedSecondsAgo(-2);

    assertTrue(stale(), "inside the margin for requests in flight and clock differences");
  }

  @Test
  void theLoginThatProvedTheMailboxPasses() {
    authenticatedSecondsAgo(60);
    StaleLoginGuard.recordReset(session, realm, user);
    StaleLoginGuard.markProven(login, user);

    assertFalse(stale());
  }

  @Test
  void theResetOfAnotherUserDoesNotCount() {
    authenticatedSecondsAgo(60);
    UserModel other = mock(UserModel.class);
    when(other.getId()).thenReturn("other-id");
    StaleLoginGuard.recordReset(session, realm, other);
    StaleLoginGuard.markProven(login, other);

    assertFalse(stale());
  }

  @Test
  void aLoginCannotOutwaitTheResetMarker() {
    authenticatedSecondsAgo(StaleLoginGuard.MIN_MAX_LOGIN_AGE_SECONDS + 60);

    assertTrue(stale(), "older than the marker is kept, so it is failed without one");
  }

  @Test
  void aLoginWithoutACompletedAuthenticatorCountsFromWhenItWasFirstSeen() {
    assertFalse(stale());
    assertNotNull(authNotes.get(StaleLoginGuard.NOTE_FIRST_SEEN));

    StaleLoginGuard.recordReset(session, realm, user);

    assertTrue(stale());
  }

  @Test
  void aStaleLoginGetsTheActionOnItsSessionAndIsFailed() {
    authenticatedSecondsAgo(60);
    StaleLoginGuard.recordReset(session, realm, user);
    RequiredActionContext context = context();
    StaleLoginGuard guard = new StaleLoginGuard();

    guard.evaluateTriggers(context);
    guard.requiredActionChallenge(context);

    verify(login).addRequiredAction(StaleLoginGuard.PROVIDER_ID);
    verify(user, never()).addRequiredAction(anyString());
    verify(context).failure();
    verify(context, never()).success();
  }

  @Test
  void aFreshLoginIsNotTouched() {
    authenticatedSecondsAgo(60);
    RequiredActionContext context = context();
    StaleLoginGuard guard = new StaleLoginGuard();

    guard.evaluateTriggers(context);
    guard.requiredActionChallenge(context);

    verify(login, never()).addRequiredAction(anyString());
    verify(context).success();
    verify(context, never()).failure();
  }

  private RequiredActionContext context() {
    RequiredActionContext context = mock(RequiredActionContext.class);
    when(context.getSession()).thenReturn(session);
    when(context.getRealm()).thenReturn(realm);
    when(context.getUser()).thenReturn(user);
    when(context.getAuthenticationSession()).thenReturn(login);
    when(context.getEvent()).thenReturn(mock(EventBuilder.class, RETURNS_SELF));
    return context;
  }
}
