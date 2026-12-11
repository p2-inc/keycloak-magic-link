package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.CONFIRM_LOGIN_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.NextStep.AUTO_LOGOUT;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.NextStep.COMPLETE;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.NextStep.LOGIN_CONFIRMATION_FORM;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.NextStep.USER_SWITCH_FORM;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.nextStep;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.provider.ProviderConfigProperty;

/** Which screen a valid Login Token leads to, and the execution options that decide it. */
class LoginTokenConfirmationTest {

  // nextStep(differentUserSignedIn, tokenAsksForConfirmation, autoLogoutAllowed, confirmLogin)

  @Test
  void aTokenIsRedeemedImmediatelyByDefault() {
    assertEquals(COMPLETE, nextStep(false, false, true, false));
    // confirm_user_switch is about another user's session; without one it changes nothing.
    assertEquals(COMPLETE, nextStep(false, true, true, false));
    assertEquals(COMPLETE, nextStep(false, false, false, false));
  }

  @Test
  void confirmLoginAsksBeforeRedemptionWhenNobodyElseIsSignedIn() {
    assertEquals(LOGIN_CONFIRMATION_FORM, nextStep(false, false, true, true));
    assertEquals(LOGIN_CONFIRMATION_FORM, nextStep(false, true, false, true));
  }

  @Test
  void anotherUsersSessionIsEndedSilentlyOnlyIfNothingAsksForConfirmation() {
    assertEquals(AUTO_LOGOUT, nextStep(true, false, true, false));
  }

  @Test
  void theTokenCanAskForTheUserSwitchConfirmation() {
    assertEquals(USER_SWITCH_FORM, nextStep(true, true, true, false));
  }

  @Test
  void withoutAutoLogoutTheUserSwitchIsAlwaysConfirmed() {
    // "Always confirm user switch" and the form authenticator both withhold the auto logout.
    assertEquals(USER_SWITCH_FORM, nextStep(true, false, false, false));
    assertEquals(USER_SWITCH_FORM, nextStep(true, true, false, false));
  }

  @Test
  void confirmLoginNeverEndsAnotherUsersSessionSilently() {
    assertEquals(USER_SWITCH_FORM, nextStep(true, false, true, true));
    assertEquals(USER_SWITCH_FORM, nextStep(true, true, true, true));
    assertEquals(USER_SWITCH_FORM, nextStep(true, false, false, true));
  }

  @Test
  void bothOptionsAreOffUnlessSetToTrue() {
    for (String option :
        List.of(ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY, CONFIRM_LOGIN_CONFIG_PROPERTY)) {
      assertFalse(LoginTokenHelper.isEnabled(contextWithConfig(null), option));
      assertFalse(LoginTokenHelper.isEnabled(contextWithConfig(Map.of()), option));
      assertFalse(LoginTokenHelper.isEnabled(contextWithConfig(Map.of(option, "false")), option));
      assertFalse(LoginTokenHelper.isEnabled(contextWithConfig(Map.of(option, "")), option));
      assertTrue(LoginTokenHelper.isEnabled(contextWithConfig(Map.of(option, "true")), option));
    }
  }

  @Test
  void anOptionIsOffWhenTheExecutionHasNoConfigAtAll() {
    AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
    when(context.getAuthenticatorConfig()).thenReturn(null);
    assertFalse(LoginTokenHelper.isEnabled(context, CONFIRM_LOGIN_CONFIG_PROPERTY));
  }

  @Test
  void oneOptionDoesNotTurnOnTheOther() {
    AuthenticationFlowContext context =
        contextWithConfig(Map.of(ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY, "true"));
    assertFalse(LoginTokenHelper.isEnabled(context, CONFIRM_LOGIN_CONFIG_PROPERTY));
  }

  @Test
  void theVerifierOffersBothOptionsSwitchedOff() {
    List<ProviderConfigProperty> properties = new LoginTokenVerifierFactory().getConfigProperties();
    for (String option :
        List.of(ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY, CONFIRM_LOGIN_CONFIG_PROPERTY)) {
      ProviderConfigProperty property =
          properties.stream().filter(p -> option.equals(p.getName())).findFirst().orElseThrow();
      assertEquals(ProviderConfigProperty.BOOLEAN_TYPE, property.getType());
      assertEquals("false", property.getDefaultValue());
    }
  }

  private static AuthenticationFlowContext contextWithConfig(Map<String, String> config) {
    AuthenticatorConfigModel model = new AuthenticatorConfigModel();
    model.setConfig(config);
    AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
    when(context.getAuthenticatorConfig()).thenReturn(model);
    return context;
  }
}
