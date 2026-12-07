package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.LoginTokenDirectGrantAuthenticator.PARAM_LOGIN_TOKEN;
import static io.phasetwo.keycloak.magic.auth.LoginTokenFlowFixture.TOKEN_ID;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.phasetwo.keycloak.magic.auth.token.LoginToken;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.models.UserModel;
import org.keycloak.representations.idm.OAuth2ErrorRepresentation;
import org.mockito.ArgumentCaptor;

/** {@code direct-grant-login-token}: a Login Token at the token endpoint, without a browser. */
class LoginTokenDirectGrantAuthenticatorTest {

  private final LoginTokenDirectGrantAuthenticator authenticator =
      new LoginTokenDirectGrantAuthenticator();
  private LoginTokenFlowFixture flow;
  private UserModel alice;

  @BeforeEach
  void setUp() {
    flow = new LoginTokenFlowFixture();
    alice = flow.user("alice-id", "alice@example.com");
  }

  @AfterEach
  void tearDown() {
    flow.close();
  }

  /** The OAuth error the caller receives, as {@code status error: description}. */
  private String failure(AuthenticationFlowError expected) {
    ArgumentCaptor<Response> response = ArgumentCaptor.forClass(Response.class);
    verify(flow.context).failure(eq(expected), response.capture());
    verify(flow.context, never()).success();
    OAuth2ErrorRepresentation error = (OAuth2ErrorRepresentation) response.getValue().getEntity();
    return response.getValue().getStatus()
        + " "
        + error.getError()
        + ": "
        + error.getErrorDescription();
  }

  @Test
  void aValidTokenCompletesTheGrant() {
    flow.token(alice);
    flow.submit(PARAM_LOGIN_TOKEN, TOKEN_ID);

    authenticator.authenticate(flow.context);

    verify(flow.context).success();
    verify(flow.context).setUser(alice);
    assertTrue(flow.useCounted());
  }

  @Test
  void theTokenIsAcceptedWithItsPrefix() {
    flow.token(alice);
    flow.submit(PARAM_LOGIN_TOKEN, "lt:" + TOKEN_ID);

    authenticator.authenticate(flow.context);

    verify(flow.context).success();
  }

  @Test
  void aSessionInTheBrowserIsIrrelevant() {
    // A direct grant has no browser: no user-switch handling, no form, no redirect.
    flow.token(alice);
    flow.signedInAs(flow.user("mallory-id", "mallory@example.com"));
    flow.submit(PARAM_LOGIN_TOKEN, TOKEN_ID);

    authenticator.authenticate(flow.context);

    verify(flow.context).success();
    verify(flow.context, never()).challenge(any());
  }

  @Test
  void aMissingTokenIsAnInvalidRequest() {
    authenticator.authenticate(flow.context);

    assertEquals(
        "401 invalid_request: Missing 'login_token' parameter",
        failure(AuthenticationFlowError.INVALID_CREDENTIALS));
  }

  @Test
  void aBlankTokenIsAnInvalidRequest() {
    flow.submit(PARAM_LOGIN_TOKEN, " ");

    authenticator.authenticate(flow.context);

    assertEquals(
        "401 invalid_request: Missing 'login_token' parameter",
        failure(AuthenticationFlowError.INVALID_CREDENTIALS));
  }

  @Test
  void anUnknownTokenIsAnInvalidGrant() {
    flow.submit(PARAM_LOGIN_TOKEN, TOKEN_ID);

    authenticator.authenticate(flow.context);

    assertEquals(
        "401 invalid_grant: Invalid or expired login token",
        failure(AuthenticationFlowError.INVALID_CREDENTIALS));
  }

  @Test
  void theReasonATokenWasRejectedIsNotRevealed() {
    // Expired, wrong client and used up all look the same to the caller.
    flow.token(alice).put(LoginToken.KEY_CLIENT_ID, "other-app");
    flow.submit(PARAM_LOGIN_TOKEN, TOKEN_ID);

    authenticator.authenticate(flow.context);

    assertEquals(
        "401 invalid_grant: Invalid or expired login token",
        failure(AuthenticationFlowError.INVALID_CREDENTIALS));
    assertFalse(flow.useCounted());
  }

  @Test
  void aUsedUpTokenIsAnInvalidGrant() {
    flow.token(alice);
    flow.store.putIfAbsent(LoginTokenHelper.USED_KEY_PREFIX + TOKEN_ID, 600);
    flow.submit(PARAM_LOGIN_TOKEN, TOKEN_ID);

    authenticator.authenticate(flow.context);

    assertEquals(
        "401 invalid_grant: Invalid or expired login token",
        failure(AuthenticationFlowError.INVALID_CREDENTIALS));
  }

  @Test
  void aDisabledUserIsReportedAsSuch() {
    flow.token(alice);
    when(alice.isEnabled()).thenReturn(false);
    flow.submit(PARAM_LOGIN_TOKEN, TOKEN_ID);

    authenticator.authenticate(flow.context);

    assertEquals(
        "400 invalid_grant: Account disabled", failure(AuthenticationFlowError.USER_DISABLED));
    assertFalse(flow.useCounted());
  }

  @Test
  void theAuthenticatorNeedsNoUserAndNoSetup() {
    assertFalse(authenticator.requiresUser());
    assertTrue(authenticator.configuredFor(flow.session, flow.realm, alice));
    authenticator.setRequiredActions(flow.session, flow.realm, alice);
    verify(alice, never()).addRequiredAction(any(String.class));
  }
}
