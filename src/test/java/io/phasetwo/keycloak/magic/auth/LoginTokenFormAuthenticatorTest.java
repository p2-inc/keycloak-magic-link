package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.LoginTokenFlowFixture.TOKEN_ID;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;

import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.cookie.CookieType;
import org.keycloak.models.UserModel;
import org.mockito.ArgumentCaptor;

/** {@code login-token-form}: a Login Token typed into a form. */
class LoginTokenFormAuthenticatorTest {

  private static final String FORM = "login-token-form.ftl";

  private final LoginTokenFormAuthenticator authenticator = new LoginTokenFormAuthenticator();
  private LoginTokenFlowFixture flow;
  private UserModel alice;
  private UserModel mallory;

  @BeforeEach
  void setUp() {
    flow = new LoginTokenFlowFixture();
    alice = flow.user("alice-id", "alice@example.com");
    mallory = flow.user("mallory-id", "mallory@example.com");
  }

  @AfterEach
  void tearDown() {
    flow.close();
  }

  @Test
  void theFormIsShownFirst() {
    authenticator.authenticate(flow.context);

    assertEquals(FORM, flow.shownForm());
    verify(flow.form, never()).setError(any());
  }

  @Test
  void anEmptySubmissionAsksForAToken() {
    authenticator.action(flow.context);

    assertEquals(FORM, flow.shownForm());
    verify(flow.form).setError("loginTokenRequired");
  }

  @Test
  void aBlankSubmissionAsksForAToken() {
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, "   ");

    authenticator.action(flow.context);

    verify(flow.form).setError("loginTokenRequired");
    verify(flow.context, never()).success();
  }

  @Test
  void aValidTokenSignsItsUserIn() {
    flow.token(alice);
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, TOKEN_ID);

    authenticator.action(flow.context);

    verify(flow.context).success();
    verify(flow.context).setUser(alice);
    assertTrue(flow.useCounted());
  }

  @Test
  void thePrefixAndSurroundingBlanksAreAccepted() {
    flow.token(alice);
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, "  lt:" + TOKEN_ID + " ");

    authenticator.action(flow.context);

    verify(flow.context).success();
  }

  @Test
  void anInvalidTokenShowsTheFormAgainInsteadOfFallingThrough() {
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, TOKEN_ID);

    authenticator.action(flow.context);

    assertEquals(FORM, flow.shownForm());
    verify(flow.form).setError("loginTokenInvalid");
    verify(flow.context, never()).attempted();
    verify(flow.context, never()).success();
  }

  @Test
  void aUsedUpTokenShowsTheFormAgain() {
    flow.token(alice);
    flow.store.putIfAbsent(LoginTokenHelper.USED_KEY_PREFIX + TOKEN_ID, 600);
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, TOKEN_ID);

    authenticator.action(flow.context);

    verify(flow.form).setError("loginTokenInvalid");
    verify(flow.context, never()).success();
  }

  @Test
  void aTokenOfADisabledUserFailsTheLogin() {
    flow.token(alice);
    org.mockito.Mockito.when(alice.isEnabled()).thenReturn(false);
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, TOKEN_ID);

    authenticator.action(flow.context);

    verify(flow.context).failure(AuthenticationFlowError.USER_DISABLED);
  }

  @Test
  void anotherUsersSessionIsNeverEndedWithoutAsking() {
    // Also for a token that does not ask for the confirmation itself.
    flow.token(mallory);
    flow.signedInAs(alice);
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, TOKEN_ID);

    authenticator.action(flow.context);

    assertEquals("login-token-user-switch.ftl", flow.shownForm());
    verify(flow.cookies, never()).expire(any());
    assertFalse(flow.useCounted());
  }

  @Test
  void confirmingTheUserSwitchRestartsTheLoginWithTheTokenAsLoginHint() {
    flow.token(mallory);
    flow.signedInAs(alice);
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, TOKEN_ID);
    authenticator.action(flow.context);
    flow.submit("action", "logout");

    authenticator.action(flow.context);

    ArgumentCaptor<Response> responses = ArgumentCaptor.forClass(Response.class);
    verify(flow.context, times(2)).challenge(responses.capture());
    Response redirect = responses.getValue();
    assertEquals(303, redirect.getStatus());
    // The token was typed in, so the authorization request never carried it: it is added here.
    String location = redirect.getLocation().toString();
    assertTrue(location.contains("login_hint=lt%3A" + TOKEN_ID), location);
    verify(flow.cookies).expire(CookieType.AUTH_SESSION_ID);
    assertFalse(flow.useCounted());
  }

  @Test
  void decliningTheUserSwitchReturnsAccessDenied() {
    flow.token(mallory);
    flow.signedInAs(alice);
    flow.submit(LoginTokenFormAuthenticator.FORM_FIELD, TOKEN_ID);
    authenticator.action(flow.context);
    flow.submit("action", "cancel");

    authenticator.action(flow.context);

    verify(flow.context)
        .failure(org.mockito.ArgumentMatchers.eq(AuthenticationFlowError.ACCESS_DENIED), any());
    verify(flow.cookies, never()).expire(any());
  }

  @Test
  void theAuthenticatorNeedsNoUserAndNoSetup() {
    assertFalse(authenticator.requiresUser());
    assertTrue(authenticator.configuredFor(flow.session, flow.realm, alice));
    authenticator.setRequiredActions(flow.session, flow.realm, alice);
    authenticator.close();
    verify(alice, never()).addRequiredAction(any(String.class));
  }
}
