package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.CONFIRM_LOGIN_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.REQUIRE_CLIENT_BINDING_CONFIG_PROPERTY;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel.Requirement;
import org.keycloak.provider.ProviderConfigProperty;

/** How the three Login Token authenticators present themselves to Keycloak and its admin UI. */
class LoginTokenAuthenticatorFactoriesTest {

  private static List<String> optionNames(AuthenticatorFactory factory) {
    return factory.getConfigProperties().stream().map(ProviderConfigProperty::getName).toList();
  }

  private static void assertCommonTraits(AuthenticatorFactory factory) {
    assertEquals("magic-link", factory.getReferenceCategory());
    assertTrue(factory.isConfigurable());
    assertFalse(factory.isUserSetupAllowed());
    assertFalse(factory.getHelpText().isBlank());
    // Lifecycle hooks hold no state; they must be callable without a server.
    factory.init(null);
    factory.postInit(null);
    factory.close();
  }

  @Test
  void theVerifier() {
    LoginTokenVerifierFactory factory = new LoginTokenVerifierFactory();

    assertEquals("login-token-verifier", factory.getId());
    assertEquals("Login Token (with login_hint)", factory.getDisplayType());
    assertInstanceOf(LoginTokenVerifier.class, factory.create(null));
    assertSame(factory.create(null), factory.create(null));
    assertEquals(
        List.of(Requirement.REQUIRED, Requirement.ALTERNATIVE, Requirement.DISABLED),
        List.of(factory.getRequirementChoices()));
    assertEquals(
        List.of(
            REQUIRE_CLIENT_BINDING_CONFIG_PROPERTY,
            ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY,
            CONFIRM_LOGIN_CONFIG_PROPERTY),
        optionNames(factory));
    assertCommonTraits(factory);
  }

  @Test
  void theForm() {
    LoginTokenFormAuthenticatorFactory factory = new LoginTokenFormAuthenticatorFactory();

    assertEquals("login-token-form", factory.getId());
    assertEquals("Login Token", factory.getDisplayType());
    assertInstanceOf(LoginTokenFormAuthenticator.class, factory.create(null));
    assertSame(factory.create(null), factory.create(null));
    assertEquals(
        List.of(Requirement.REQUIRED, Requirement.ALTERNATIVE, Requirement.DISABLED),
        List.of(factory.getRequirementChoices()));
    // The form always asks before a user switch and is itself the confirmation of a login, so it
    // offers neither of the verifier's two options.
    assertEquals(List.of(REQUIRE_CLIENT_BINDING_CONFIG_PROPERTY), optionNames(factory));
    assertCommonTraits(factory);
  }

  @Test
  void theDirectGrant() {
    LoginTokenDirectGrantAuthenticator factory = new LoginTokenDirectGrantAuthenticator();

    assertEquals("direct-grant-login-token", factory.getId());
    assertEquals("Login Token Direct Grant", factory.getDisplayType());
    // Not offered as an alternative: a direct grant flow has nothing to fall back to.
    assertEquals(
        List.of(Requirement.REQUIRED, Requirement.DISABLED),
        List.of(factory.getRequirementChoices()));
    assertEquals(List.of(REQUIRE_CLIENT_BINDING_CONFIG_PROPERTY), optionNames(factory));
    assertEquals("magic-link", factory.getReferenceCategory());
    assertTrue(factory.isConfigurable());
    assertFalse(factory.isUserSetupAllowed());
    assertTrue(factory.getHelpText().contains("login_token"));
  }

  @Test
  void clientBindingIsStrictUnlessSwitchedOff() {
    ProviderConfigProperty option = LoginTokenHelper.requireClientBindingConfigProperty();

    assertEquals(ProviderConfigProperty.BOOLEAN_TYPE, option.getType());
    assertEquals("true", String.valueOf(option.getDefaultValue()));
  }
}
