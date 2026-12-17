package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.MagicLink.EMAIL_OTP_SHOW_CANCEL_CONFIG_PROPERTY;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.phasetwo.keycloak.magic.MagicLink;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.util.AuthenticatorUtils;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.MockedStatic;

/** {@code ext-email-otp}: the optional Cancel button on the code form. */
class EmailOtpAuthenticatorTest {

  private static final String CODE = "123456";

  private final EmailOtpAuthenticator authenticator = new EmailOtpAuthenticator();
  private final MultivaluedMap<String, String> formData = new MultivaluedHashMap<>();
  private final Map<String, String> authNotes = new HashMap<>();

  private AuthenticationFlowContext context;
  private AuthenticationSessionModel authSession;
  private LoginFormsProvider form;
  private EventBuilder event;
  private UserModel user;

  @BeforeEach
  void setUp() {
    context = mock(AuthenticationFlowContext.class);
    authSession = mock(AuthenticationSessionModel.class);
    form = mock(LoginFormsProvider.class, RETURNS_SELF);
    event = mock(EventBuilder.class, RETURNS_SELF);
    user = mock(UserModel.class);

    HttpRequest request = mock(HttpRequest.class);
    when(request.getDecodedFormParameters()).thenReturn(formData);
    when(context.getHttpRequest()).thenReturn(request);

    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setId("otp-execution");
    when(context.getExecution()).thenReturn(execution);
    when(context.form()).thenReturn(form);
    when(form.createForm(anyString())).thenReturn(mock(Response.class));
    when(context.getEvent()).thenReturn(event);

    // Realm brute-force detection off, so the authenticator's own per-code guess cap applies.
    RealmModel realm = mock(RealmModel.class);
    when(context.getRealm()).thenReturn(realm);

    // A code was already sent, so re-rendering the form sends no email.
    authNotes.put(EmailOtpAuthenticator.USER_AUTH_NOTE_OTP_CODE, CODE);
    when(authSession.getAuthNote(anyString())).thenAnswer(i -> authNotes.get(i.getArgument(0)));
    doAnswer(i -> authNotes.remove(i.getArgument(0))).when(authSession).removeAuthNote(anyString());
    doAnswer(i -> authNotes.put(i.getArgument(0), i.getArgument(1)))
        .when(authSession)
        .setAuthNote(anyString(), anyString());
    when(authSession.getAuthenticatedUser()).thenReturn(user);
    when(context.getAuthenticationSession()).thenReturn(authSession);

    when(user.getEmail()).thenReturn("alice@example.com");
    when(context.getUser()).thenReturn(user);
  }

  private void showCancel(String value) {
    AuthenticatorConfigModel config = new AuthenticatorConfigModel();
    config.setConfig(new HashMap<>(Map.of(EMAIL_OTP_SHOW_CANCEL_CONFIG_PROPERTY, value)));
    when(context.getAuthenticatorConfig()).thenReturn(config);
  }

  private void action() {
    try (MockedStatic<AuthenticatorUtils> utils = mockStatic(AuthenticatorUtils.class)) {
      authenticator.action(context);
    }
  }

  @Test
  void cancelEndsTheLoginWhenEnabled() {
    showCancel("true");
    formData.add(EmailOtpAuthenticator.FORM_PARAM_CANCEL, "Cancel");

    action();

    verify(context).cancelLogin();
    verify(context, never()).failureChallenge(any(), any());
    verify(context, never()).success();
    verify(event, never()).error(anyString());
  }

  @Test
  void cancelWorksForALockedOutUser() {
    showCancel("true");
    formData.add(EmailOtpAuthenticator.FORM_PARAM_CANCEL, "Cancel");

    try (MockedStatic<AuthenticatorUtils> utils = mockStatic(AuthenticatorUtils.class)) {
      utils
          .when(() -> AuthenticatorUtils.getDisabledByBruteForceEventError(context, user))
          .thenReturn(Errors.USER_TEMPORARILY_DISABLED);

      authenticator.action(context);
    }

    verify(context).cancelLogin();
    verify(event, never()).error(anyString());
    verify(context, never()).forceChallenge(any());
  }

  @Test
  void cancelIsIgnoredWhenNotConfigured() {
    formData.add(EmailOtpAuthenticator.FORM_PARAM_CANCEL, "Cancel");

    action();

    verify(context, never()).cancelLogin();
    verify(context).failureChallenge(any(AuthenticationFlowError.class), any());
  }

  @Test
  void cancelIsIgnoredWhenDisabled() {
    showCancel("false");
    formData.add(EmailOtpAuthenticator.FORM_PARAM_CANCEL, "Cancel");

    action();

    verify(context, never()).cancelLogin();
    verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any());
  }

  @Test
  void theFormShowsCancelOnlyWhenEnabled() {
    showCancel("true");
    authenticator.authenticate(context);
    verify(form).setAttribute(EmailOtpAuthenticator.FORM_ATTRIBUTE_SHOW_CANCEL, true);
  }

  @Test
  void theFormHidesCancelByDefault() {
    authenticator.authenticate(context);
    verify(form).setAttribute(EmailOtpAuthenticator.FORM_ATTRIBUTE_SHOW_CANCEL, false);
  }

  @Test
  void aWrongCodeIsStillAFailedAttempt() {
    showCancel("true");
    formData.add(EmailOtpAuthenticator.FORM_PARAM_OTP_CODE, "000000");

    action();

    verify(context).failureChallenge(eq(AuthenticationFlowError.INVALID_CREDENTIALS), any());
    verify(context, never()).cancelLogin();
  }

  @Test
  void theRightCodeStillSignsIn() {
    showCancel("true");
    formData.add(EmailOtpAuthenticator.FORM_PARAM_OTP_CODE, CODE);

    action();

    verify(context).success();
    verify(user).setEmailVerified(true);
  }

  @Test
  void resendStillReChallenges() {
    showCancel("true");
    formData.add("resend", "Resend");

    try (MockedStatic<MagicLink> magicLink = mockStatic(MagicLink.class, CALLS_REAL_METHODS);
        MockedStatic<AuthenticatorUtils> utils = mockStatic(AuthenticatorUtils.class)) {
      magicLink
          .when(() -> MagicLink.sendOtpEmail(any(), any(), anyString(), anyBoolean()))
          .thenReturn(true);

      authenticator.action(context);
    }

    verify(authSession).removeAuthNote(EmailOtpAuthenticator.USER_AUTH_NOTE_OTP_CODE);
    verify(context).challenge(any());
    verify(context, never()).cancelLogin();
  }

  @Test
  void theFactoryOffersTheSettingOffByDefault() {
    ProviderConfigProperty property =
        new EmailOtpAuthenticatorFactory()
            .getConfigProperties().stream()
                .filter(p -> EMAIL_OTP_SHOW_CANCEL_CONFIG_PROPERTY.equals(p.getName()))
                .findFirst()
                .orElseThrow();

    assertEquals(ProviderConfigProperty.BOOLEAN_TYPE, property.getType());
    assertEquals(false, property.getDefaultValue());
    assertTrue(property.getLabel().contains("cancel"));
  }
}
