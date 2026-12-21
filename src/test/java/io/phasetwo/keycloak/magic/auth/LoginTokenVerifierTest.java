package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.LoginTokenFlowFixture.REDIRECT_URI;
import static io.phasetwo.keycloak.magic.auth.LoginTokenFlowFixture.TOKEN_ID;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.CONFIRM_LOGIN_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.REQUIRE_CLIENT_BINDING_CONFIG_PROPERTY;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.phasetwo.keycloak.magic.auth.token.LoginToken;
import jakarta.ws.rs.core.Response;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.cookie.CookieType;
import org.keycloak.events.Details;
import org.keycloak.models.Constants;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.mockito.ArgumentCaptor;

/** {@code login-token-verifier}: a Login Token arriving in {@code login_hint}. */
class LoginTokenVerifierTest {

  private final LoginTokenVerifier verifier = new LoginTokenVerifier();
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

  private void assertRejected() {
    verify(flow.context).attempted();
    verify(flow.context, never()).success();
    verify(flow.context).setForwardedInfoMessage("loginTokenInvalid");
    // The token must not survive as a username suggestion for the next authenticator.
    assertNull(flow.clientNotes.get(OIDCLoginProtocol.LOGIN_HINT_PARAM));
    assertFalse(flow.useCounted());
  }

  // --- Requests this authenticator leaves alone -------------------------------------------------

  @Test
  void aRequestWithoutLoginHintIsLeftToTheNextAuthenticator() {
    verifier.authenticate(flow.context);

    verify(flow.context).attempted();
    verify(flow.context, never()).setForwardedInfoMessage(any());
  }

  @Test
  void aLoginHintThatIsNotATokenIsLeftUntouched() {
    flow.clientNotes.put(OIDCLoginProtocol.LOGIN_HINT_PARAM, "alice@example.com");

    verifier.authenticate(flow.context);

    verify(flow.context).attempted();
    assertEquals("alice@example.com", flow.clientNotes.get(OIDCLoginProtocol.LOGIN_HINT_PARAM));
  }

  @Test
  void aFormPostWithNothingPendingIsLeftToTheNextAuthenticator() {
    verifier.action(flow.context);

    verify(flow.context).attempted();
  }

  // --- Redemption -----------------------------------------------------------------------------

  @Test
  void aValidTokenSignsItsUserInAtOnce() {
    flow.token(alice);
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    verify(flow.context).success();
    verify(flow.context).setUser(alice);
    verify(flow.authSession).setAuthenticatedUser(alice);
    verify(flow.context, never()).challenge(any());
    assertTrue(flow.useCounted());
    assertNull(flow.clientNotes.get(OIDCLoginProtocol.LOGIN_HINT_PARAM));
  }

  @Test
  void theTokensLevelIsRecordedAndCopiedToTheUserSession() {
    flow.token(alice).put(LoginToken.KEY_LOA, "2");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    String levels = flow.userSessionNotes.get(Constants.LOA_MAP);
    assertTrue(levels != null && levels.contains("\"2\""), "levels were " + levels);
  }

  @Test
  void theLevelsBelowTheTokensAreRecordedWithItIfTheFlowAsksForThem() {
    // Keycloak's level condition accepts only an entry for exactly its own level. Without the
    // level 1 entry a flow with a condition per level prompts a user who holds level 2.
    flow.flowHasConditionsForLevels(1, 2);
    flow.token(alice).put(LoginToken.KEY_LOA, "2");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    String levels = flow.userSessionNotes.get(Constants.LOA_MAP);
    assertTrue(levels.contains("\"1\"") && levels.contains("\"2\""), "levels were " + levels);
    // The token's own level stays the level of this login.
    assertEquals("2", flow.authNotes.get(Constants.LEVEL_OF_AUTHENTICATION));
  }

  @Test
  void aLevelTheFlowHasNoConditionForIsNotRecorded() {
    // Keycloak stops reading a session's levels at the first one without a condition, so an
    // entry for level 1 would hide level 2.
    flow.flowHasConditionsForLevels(2);
    flow.token(alice).put(LoginToken.KEY_LOA, "2");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    String levels = flow.userSessionNotes.get(Constants.LOA_MAP);
    assertTrue(levels.contains("\"2\"") && !levels.contains("\"1\""), "levels were " + levels);
  }

  @Test
  void aTokenNeverRecordsALevelAboveItsOwn() {
    flow.flowHasConditionsForLevels(1, 2);
    flow.token(alice).put(LoginToken.KEY_LOA, "1");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    String levels = flow.userSessionNotes.get(Constants.LOA_MAP);
    assertTrue(levels.contains("\"1\"") && !levels.contains("\"2\""), "levels were " + levels);
  }

  @Test
  void aSingleUseTokenIsRejectedTheSecondTime() {
    flow.token(alice);
    flow.loginHint(TOKEN_ID);
    verifier.authenticate(flow.context);
    flow.close();

    flow = second(flow);
    flow.loginHint(TOKEN_ID);
    verifier.authenticate(flow.context);

    verify(flow.context).attempted();
    verify(flow.context, never()).success();
  }

  /** A second browser presenting the same token against the same store and users. */
  private LoginTokenFlowFixture second(LoginTokenFlowFixture first) {
    LoginTokenFlowFixture next = new LoginTokenFlowFixture();
    next.user("alice-id", "alice@example.com");
    first.store.keys().forEach(key -> next.store.put(key, 600, first.store.get(key)));
    return next;
  }

  @Test
  void setEmailVerifiedMarksTheEmailVerified() {
    flow.token(alice).put(LoginToken.KEY_SEV, "true");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    verify(alice).setEmailVerified(true);
    verify(alice).removeRequiredAction(UserModel.RequiredAction.VERIFY_EMAIL.name());
  }

  @Test
  void setEmailVerifiedRemovesCredentialsStoredBeforeTheFirstVerification() {
    SubjectCredentialManager credentials = flow.withStoredPassword(alice, "password-id");
    flow.token(alice).put(LoginToken.KEY_SEV, "true");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    verify(credentials).removeStoredCredentialById("password-id");
    verify(alice).setEmailVerified(true);
    verify(alice, never()).addRequiredAction(UserModel.RequiredAction.UPDATE_PASSWORD);
  }

  @Test
  void setEmailVerifiedKeepsCredentialsWhenTheTokenSaysSo() {
    SubjectCredentialManager credentials = flow.withStoredPassword(alice, "password-id");
    Map<String, String> notes = flow.token(alice);
    notes.put(LoginToken.KEY_SEV, "true");
    notes.put(LoginToken.KEY_SEV_RESET_CREDENTIALS, "false");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    verify(credentials, never()).removeStoredCredentialById(any());
    verify(alice).setEmailVerified(true);
  }

  @Test
  void setEmailVerifiedLeavesAnAlreadyVerifiedUserAlone() {
    SubjectCredentialManager credentials = flow.withStoredPassword(alice, "password-id");
    when(alice.isEmailVerified()).thenReturn(true);
    flow.token(alice).put(LoginToken.KEY_SEV, "true");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    verify(credentials, never()).removeStoredCredentialById(any());
    verify(alice, never()).setEmailVerified(true);
    verify(alice).removeRequiredAction(UserModel.RequiredAction.VERIFY_EMAIL.name());
  }

  @Test
  void withoutSetEmailVerifiedTheEmailIsNotTouched() {
    flow.token(alice);
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    verify(alice, never()).setEmailVerified(true);
  }

  @Test
  void rememberMeIsHonouredOnlyIfTheRealmAllowsIt() {
    flow.token(alice).put(LoginToken.KEY_REMEMBER_ME, "true");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);
    assertNull(flow.authNotes.get(Details.REMEMBER_ME), "realm has remember me off");

    flow.close();
    flow = new LoginTokenFlowFixture();
    alice = flow.user("alice-id", "alice@example.com");
    when(flow.realm.isRememberMe()).thenReturn(true);
    flow.token(alice).put(LoginToken.KEY_REMEMBER_ME, "true");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);
    assertEquals("true", flow.authNotes.get(Details.REMEMBER_ME));
  }

  @Test
  void aTokenWithoutLevelGrantsLevelOne() {
    flow.token(alice).remove(LoginToken.KEY_LOA);
    flow.loginHint(TOKEN_ID);
    org.keycloak.models.AuthenticationExecutionModel execution =
        new org.keycloak.models.AuthenticationExecutionModel();
    execution.setParentFlow("flow-id");
    when(flow.context.getExecution()).thenReturn(execution);

    verifier.authenticate(flow.context);

    verify(flow.context).success();
    assertTrue(flow.userSessionNotes.get(Constants.LOA_MAP).contains("\"1\""));
  }

  @Test
  void aTokenWithoutLevelTakesTheLevelOfTheConditionNextToTheVerifier() {
    flow.token(alice).remove(LoginToken.KEY_LOA);
    flow.loginHint(TOKEN_ID);
    org.keycloak.models.AuthenticationExecutionModel verifierExecution =
        new org.keycloak.models.AuthenticationExecutionModel();
    verifierExecution.setParentFlow("flow-id");
    when(flow.context.getExecution()).thenReturn(verifierExecution);
    org.keycloak.models.AuthenticationExecutionModel condition =
        new org.keycloak.models.AuthenticationExecutionModel();
    condition.setAuthenticator("conditional-level-of-authentication");
    condition.setAuthenticatorConfig("condition-config");
    when(flow.realm.getAuthenticationExecutionsStream("flow-id"))
        .thenAnswer(call -> java.util.stream.Stream.of(condition));
    org.keycloak.models.AuthenticatorConfigModel config =
        new org.keycloak.models.AuthenticatorConfigModel();
    config.setConfig(Map.of("loa-condition-level", "2"));
    when(flow.realm.getAuthenticatorConfigById("condition-config")).thenReturn(config);

    verifier.authenticate(flow.context);

    verify(flow.context).success();
    assertTrue(flow.userSessionNotes.get(Constants.LOA_MAP).contains("\"2\""));
  }

  // --- Stateless tokens -----------------------------------------------------------------------

  @Test
  void aStatelessTokenSignsItsUserInAndCountsTheUseUnderItsOwnId() {
    String tokenId = flow.statelessToken(alice, payload -> {});
    flow.loginHint(tokenId);

    verifier.authenticate(flow.context);

    verify(flow.context).success();
    verify(flow.context).setUser(alice);
    // Nothing is stored for the token itself; the use marker is keyed by its salt, not the token.
    assertEquals(1, flow.store.keys().size());
    String marker = flow.store.keys().iterator().next();
    assertTrue(marker.startsWith(LoginTokenHelper.USED_KEY_PREFIX), marker);
    assertFalse(marker.contains(tokenId), "the marker must not contain the credential");
  }

  @Test
  void aStatelessTokenCarriesItsFlags() {
    String tokenId =
        flow.statelessToken(mallory, payload -> payload.setConfirmUserSwitch(true).setLoa(2));
    flow.loginHint(tokenId);
    flow.signedInAs(alice);

    verifier.authenticate(flow.context);

    assertEquals("login-token-user-switch.ftl", flow.shownForm());
  }

  @Test
  void aStatelessTokenThatWasTamperedWithIsRejected() {
    String tokenId = flow.statelessToken(alice, payload -> {});
    // Not the last character: its low bits are padding and do not reach the decoded bytes.
    int middle = tokenId.length() / 2;
    String tampered =
        tokenId.substring(0, middle)
            + (tokenId.charAt(middle) == 'A' ? 'B' : 'A')
            + tokenId.substring(middle + 1);
    flow.loginHint(tampered);

    verifier.authenticate(flow.context);

    verify(flow.context).attempted();
    verify(flow.context, never()).success();
    assertTrue(flow.store.keys().isEmpty());
  }

  @Test
  void anExecutionConfigWithoutTheBindingOptionStaysStrict() {
    flow.token(alice).remove(LoginToken.KEY_CLIENT_ID);
    flow.loginHint(TOKEN_ID);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "false");

    verifier.authenticate(flow.context);

    assertRejected();
  }

  // --- Tokens that must not be accepted -------------------------------------------------------

  @Test
  void anUnknownTokenIsRejected() {
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    assertRejected();
  }

  @Test
  void anExpiredTokenIsRejected() {
    flow.token(alice)
        .put(LoginToken.KEY_EXPIRY, String.valueOf(System.currentTimeMillis() / 1000L - 5));
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    assertRejected();
  }

  @Test
  void aTokenWithADamagedExpiryIsRejected() {
    flow.token(alice).put(LoginToken.KEY_EXPIRY, "soon");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    assertRejected();
  }

  @Test
  void inputThatIsNotATokenIdNeverReachesTheStore() {
    flow.store.put(LoginTokenHelper.DATA_KEY_PREFIX + "x.revoked", 600, Map.of());
    flow.loginHint("x.revoked");

    verifier.authenticate(flow.context);

    assertRejected();
  }

  @Test
  void aTokenForAnotherClientIsRejected() {
    flow.token(alice).put(LoginToken.KEY_CLIENT_ID, "other-app");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    assertRejected();
  }

  @Test
  void anUnboundTokenIsRejectedUnlessTheExecutionOptsOut() {
    flow.token(alice).remove(LoginToken.KEY_CLIENT_ID);
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);
    assertRejected();

    flow.close();
    flow = new LoginTokenFlowFixture();
    alice = flow.user("alice-id", "alice@example.com");
    flow.token(alice).remove(LoginToken.KEY_CLIENT_ID);
    flow.loginHint(TOKEN_ID);
    flow.executionOption(REQUIRE_CLIENT_BINDING_CONFIG_PROPERTY, "false");

    verifier.authenticate(flow.context);
    verify(flow.context).success();
  }

  @Test
  void aTokenOfADisabledUserFailsTheLogin() {
    flow.token(alice);
    flow.loginHint(TOKEN_ID);
    when(alice.isEnabled()).thenReturn(false);

    verifier.authenticate(flow.context);

    verify(flow.context).failure(AuthenticationFlowError.USER_DISABLED);
    assertNull(flow.clientNotes.get(OIDCLoginProtocol.LOGIN_HINT_PARAM));
    assertFalse(flow.useCounted());
  }

  @Test
  void aTokenOfADeletedUserFailsTheLogin() {
    flow.token(flow.user("ghost-id", "ghost@example.com")).put(LoginToken.KEY_USER_ID, "nobody");
    flow.loginHint(TOKEN_ID);

    verifier.authenticate(flow.context);

    verify(flow.context).failure(AuthenticationFlowError.USER_DISABLED);
  }

  // --- Another user is signed in --------------------------------------------------------------

  @Test
  void aTokenForTheUserWhoIsSignedInIsRedeemedNormally() {
    flow.token(alice);
    flow.loginHint(TOKEN_ID);
    flow.signedInAs(alice);

    verifier.authenticate(flow.context);

    verify(flow.context).success();
  }

  @Test
  void byDefaultAnotherUsersSessionIsEndedAndTheLoginRestarted() {
    flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.signedInAs(alice);
    flow.clientNotes.put(OIDCLoginProtocol.STATE_PARAM, "st4te");
    flow.clientNotes.put(OIDCLoginProtocol.NONCE_PARAM, "n0nce");
    flow.clientNotes.put(OIDCLoginProtocol.SCOPE_PARAM, "openid");
    flow.clientNotes.put(OIDCLoginProtocol.CODE_CHALLENGE_PARAM, "challenge");
    flow.clientNotes.put(OIDCLoginProtocol.CODE_CHALLENGE_METHOD_PARAM, "S256");

    verifier.authenticate(flow.context);

    Response redirect = flow.challenge();
    assertEquals(303, redirect.getStatus());
    String location = redirect.getLocation().toString();
    assertTrue(
        location.startsWith("https://sso.example.com/realms/test/protocol/openid-connect/auth?"),
        location);
    // The caller's PKCE and CSRF state must survive the restart.
    for (String expected :
        new String[] {
          "client_id=app",
          "login_hint=lt%3A" + TOKEN_ID,
          "state=st4te",
          "nonce=n0nce",
          "scope=openid",
          "code_challenge=challenge",
          "code_challenge_method=S256"
        }) {
      assertTrue(location.contains(expected), expected + " missing in " + location);
    }
    verify(flow.cookies).expire(CookieType.AUTH_SESSION_ID);
    // The token is redeemed by the restarted login, not by this request.
    assertFalse(flow.useCounted());
    verify(flow.context, never()).success();
  }

  @Test
  void aTokenCanAskForConfirmationBeforeTheOtherSessionIsEnded() {
    flow.token(mallory).put(LoginToken.KEY_CONFIRM_USER_SWITCH, "true");
    flow.loginHint(TOKEN_ID);
    flow.signedInAs(alice);

    verifier.authenticate(flow.context);

    assertEquals("login-token-user-switch.ftl", flow.shownForm());
    assertEquals("alice@example.com", flow.formAttributes.get("currentUsername"));
    assertEquals("mallory@example.com", flow.formAttributes.get("targetUsername"));
    verify(flow.cookies, never()).expire(any());
    assertFalse(flow.useCounted());
  }

  @Test
  void theExecutionCanEnforceThatConfirmationForEveryToken() {
    flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.signedInAs(alice);
    flow.executionOption(ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY, "true");

    verifier.authenticate(flow.context);

    assertEquals("login-token-user-switch.ftl", flow.shownForm());
    verify(flow.cookies, never()).expire(any());
  }

  @Test
  void confirmingTheUserSwitchEndsTheSessionAndRestartsTheLogin() {
    flow.token(mallory).put(LoginToken.KEY_CONFIRM_USER_SWITCH, "true");
    flow.loginHint(TOKEN_ID);
    flow.signedInAs(alice);
    verifier.authenticate(flow.context);
    flow.submit("action", "logout");

    verifier.action(flow.context);

    ArgumentCaptor<Response> responses = ArgumentCaptor.forClass(Response.class);
    verify(flow.context, org.mockito.Mockito.times(2)).challenge(responses.capture());
    assertEquals(303, responses.getValue().getStatus());
    verify(flow.cookies).expire(CookieType.AUTH_SESSION_ID);
  }

  @Test
  void decliningTheUserSwitchReturnsToTheClientWithAccessDenied() {
    flow.token(mallory).put(LoginToken.KEY_CONFIRM_USER_SWITCH, "true");
    flow.loginHint(TOKEN_ID);
    flow.signedInAs(alice);
    flow.clientNotes.put(OIDCLoginProtocol.STATE_PARAM, "st4te");
    verifier.authenticate(flow.context);
    flow.submit("action", "cancel");

    verifier.action(flow.context);

    assertAccessDenied("state=st4te");
    verify(flow.cookies, never()).expire(any());
    assertFalse(flow.useCounted());
  }

  private void assertAccessDenied(String... expectedInLocation) {
    ArgumentCaptor<Response> response = ArgumentCaptor.forClass(Response.class);
    verify(flow.context).failure(eq(AuthenticationFlowError.ACCESS_DENIED), response.capture());
    String location = response.getValue().getLocation().toString();
    assertTrue(location.startsWith(REDIRECT_URI + "?error=access_denied"), location);
    for (String expected : expectedInLocation) {
      assertTrue(location.contains(expected), expected + " missing in " + location);
    }
    verify(flow.context, never()).success();
  }

  // --- "Confirm before login" -----------------------------------------------------------------

  @Test
  void confirmBeforeLoginShowsTheAccountAndRedeemsNothing() {
    flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "true");

    verifier.authenticate(flow.context);

    assertEquals("login-token-confirm.ftl", flow.shownForm());
    assertEquals("mallory@example.com", flow.formAttributes.get("targetUsername"));
    verify(flow.context, never()).success();
    verify(flow.context, never()).setUser(any());
    // A scanner that only fetches the link must not use the token up.
    assertFalse(flow.useCounted());
  }

  @Test
  void continuingRedeemsTheToken() {
    flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "true");
    verifier.authenticate(flow.context);
    flow.submit("action", "continue");

    verifier.action(flow.context);

    verify(flow.context).success();
    verify(flow.context).setUser(mallory);
    assertTrue(flow.useCounted());
    // The page is shown once, not again for the redemption it led to.
    verify(flow.context).challenge(any());
  }

  @Test
  void cancellingLeavesTheTokenUnusedAndReturnsAccessDenied() {
    flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "true");
    verifier.authenticate(flow.context);
    flow.submit("action", "cancel");

    verifier.action(flow.context);

    assertAccessDenied();
    assertFalse(flow.useCounted());
  }

  @Test
  void aSubmissionWithoutAnActionCountsAsCancel() {
    flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "true");
    verifier.authenticate(flow.context);

    verifier.action(flow.context);

    assertAccessDenied();
  }

  @Test
  void aTokenThatExpiredWhileThePageWasOpenIsRejectedOnContinue() {
    Map<String, String> token = flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "true");
    verifier.authenticate(flow.context);
    token.put(LoginToken.KEY_EXPIRY, String.valueOf(System.currentTimeMillis() / 1000L - 5));
    flow.submit("action", "continue");

    verifier.action(flow.context);

    assertRejected();
  }

  @Test
  void withConfirmBeforeLoginAnotherUsersSessionIsNeverEndedSilently() {
    flow.token(mallory);
    flow.loginHint(TOKEN_ID);
    flow.signedInAs(alice);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "true");

    verifier.authenticate(flow.context);

    assertEquals("login-token-user-switch.ftl", flow.shownForm());
    verify(flow.cookies, never()).expire(any());
  }

  @Test
  void aSessionThatAppearedWhileThePageWasOpenIsNotOverwrittenUnnoticed() {
    flow.token(mallory).put(LoginToken.KEY_CONFIRM_USER_SWITCH, "true");
    flow.loginHint(TOKEN_ID);
    flow.executionOption(CONFIRM_LOGIN_CONFIG_PROPERTY, "true");
    verifier.authenticate(flow.context);
    flow.signedInAs(alice);
    flow.submit("action", "continue");

    verifier.action(flow.context);

    verify(flow.context, never()).success();
    assertFalse(flow.useCounted());
    assertEquals(TOKEN_ID, flow.authNotes.get(LoginTokenHelper.NOTE_PENDING_TOKEN));
  }

  // --- Contract with the flow engine ----------------------------------------------------------

  @Test
  void theAuthenticatorNeedsNoUserAndNoSetup() {
    assertFalse(verifier.requiresUser());
    assertTrue(verifier.configuredFor(flow.session, flow.realm, alice));
    verifier.setRequiredActions(flow.session, flow.realm, alice);
    verifier.close();
    verify(alice, never()).addRequiredAction(any(String.class));
  }
}
