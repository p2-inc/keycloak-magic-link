package io.phasetwo.keycloak.magic.auth.cloudflare;

import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.ACTION;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.SITE_KEY;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.configModel;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.phasetwo.keycloak.magic.auth.util.CloudflareTurnstile;
import jakarta.ws.rs.core.Response;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/** Covers only the fail-closed guard; the credential paths run in the Testcontainers suite. */
class CloudflareTurnstileUsernamePasswordAuthenticatorTest {

  private CloudflareTurnstileUsernamePasswordAuthenticator authenticator;
  private AuthenticationFlowContext context;
  private Response errorPage;

  @BeforeEach
  void setUp() {
    authenticator =
        new CloudflareTurnstileUsernamePasswordAuthenticator(mock(KeycloakSession.class));
    context = mock(AuthenticationFlowContext.class);
    LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
    errorPage = mock(Response.class);

    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setId("execution-id");
    when(context.getExecution()).thenReturn(execution);
    when(context.form()).thenReturn(form);
    when(form.createErrorPage(any())).thenReturn(errorPage);

    // Site key entered, secret missing.
    Map<String, String> config = new HashMap<>();
    config.put(CloudflareTurnstile.CF_SITE_KEY, SITE_KEY);
    config.put(CloudflareTurnstile.CF_ACTION, ACTION);
    when(context.getAuthenticatorConfig()).thenReturn(configModel(config));
  }

  @Test
  void authenticateFailsClosedWhenPartiallyConfigured() {
    authenticator.authenticate(context);

    verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR, errorPage);
    verify(context, never()).challenge(any());
  }

  @Test
  void actionFailsClosedWhenPartiallyConfigured() {
    authenticator.action(context);

    verify(context).failure(AuthenticationFlowError.INTERNAL_ERROR, errorPage);
    verify(context, never()).success();
  }

  /**
   * A failed Turnstile check flags the session for a downstream conditional step-up, but must never
   * alter the user's email-verification state — even when the (removed) legacy "verify email on
   * CAPTCHA failure" option is present in the authenticator config.
   */
  @Test
  void failedCaptchaFlagsSessionButNeverTouchesEmailVerification() {
    AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    UserModel user = mock(UserModel.class);
    when(context.getAuthenticationSession()).thenReturn(authSession);
    when(context.getUser()).thenReturn(user);

    Map<String, String> config = new HashMap<>();
    config.put(CloudflareTurnstile.CF_SITE_KEY, SITE_KEY);
    config.put(CloudflareTurnstile.CF_ACTION, ACTION);
    // Legacy flag that previously un-verified the email; the current code must ignore it entirely.
    config.put("verify_email_on_captcha_fail", "true");
    when(context.getAuthenticatorConfig()).thenReturn(configModel(config));

    authenticator.recordTurnstileOutcome(context, false);

    verify(authSession).setAuthNote(CloudflareTurnstile.TURNSTILE_FAILED, "true");
    verify(user, never()).setEmailVerified(anyBoolean());
    verify(user, never()).addRequiredAction(any(UserModel.RequiredAction.class));
    verify(user, never()).addRequiredAction(any(String.class));
  }

  /** A passing CAPTCHA leaves the session flag unset and never touches the user. */
  @Test
  void passedCaptchaLeavesSessionAndUserUntouched() {
    AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    UserModel user = mock(UserModel.class);
    when(context.getAuthenticationSession()).thenReturn(authSession);
    when(context.getUser()).thenReturn(user);

    authenticator.recordTurnstileOutcome(context, true);

    verify(authSession, never()).setAuthNote(any(), any());
    verify(user, never()).setEmailVerified(anyBoolean());
    verify(user, never()).addRequiredAction(any(UserModel.RequiredAction.class));
  }
}
