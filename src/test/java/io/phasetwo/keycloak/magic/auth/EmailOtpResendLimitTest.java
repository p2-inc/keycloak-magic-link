package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.DEFAULT_MAX_OTP_ATTEMPTS;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.DEFAULT_MAX_RESENDS;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.DEFAULT_RESEND_COOLDOWN_SECONDS;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.FORM_PARAM_OTP_CODE;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.FORM_PARAM_RESEND;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.MAX_RESENDS_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.USER_AUTH_NOTE_OTP_ATTEMPTS;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.USER_AUTH_NOTE_OTP_CODE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.common.util.Time;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.MockedStatic;

/**
 * Resend limits of {@link EmailOtpAuthenticator}: a cooldown between sends, a maximum number of
 * resends per authentication session, and a total guess budget that resending cannot refresh
 * indefinitely. Runs with the realm's brute-force detection off, where the authenticator's own caps
 * are the only protection.
 */
class EmailOtpResendLimitTest {

  private static final int ROUNDS = 20;

  private AuthenticationFlowContext context;
  private MockedStatic<MagicLink> magicLink;
  private final Map<String, String> authNotes = new HashMap<>();
  private final Map<String, String> config = new HashMap<>();
  private final MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();
  private final List<String> sentCodes = new ArrayList<>();
  private final List<String> shownErrors = new ArrayList<>();

  @BeforeEach
  void setUp() {
    context = mock(AuthenticationFlowContext.class);

    RealmModel realm = mock(RealmModel.class);
    when(realm.isBruteForceProtected()).thenReturn(false);
    when(context.getRealm()).thenReturn(realm);

    UserModel user = mock(UserModel.class);
    when(user.getEmail()).thenReturn("user@example.com");
    when(context.getUser()).thenReturn(user);

    AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    when(authSession.getAuthenticatedUser()).thenReturn(user);
    doAnswer(c -> authNotes.get(c.<String>getArgument(0)))
        .when(authSession)
        .getAuthNote(anyString());
    doAnswer(
            c -> {
              authNotes.put(c.getArgument(0), c.getArgument(1));
              return null;
            })
        .when(authSession)
        .setAuthNote(anyString(), anyString());
    doAnswer(
            c -> {
              authNotes.remove(c.<String>getArgument(0));
              return null;
            })
        .when(authSession)
        .removeAuthNote(anyString());
    when(context.getAuthenticationSession()).thenReturn(authSession);

    AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
    configModel.setConfig(config);
    when(context.getAuthenticatorConfig()).thenReturn(configModel);

    HttpRequest request = mock(HttpRequest.class);
    when(request.getDecodedFormParameters()).thenReturn(formParams);
    when(context.getHttpRequest()).thenReturn(request);

    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setId("otp-execution-id");
    when(context.getExecution()).thenReturn(execution);

    LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
    when(form.createForm(anyString())).thenAnswer(c -> Response.ok().build());
    doAnswer(
            c -> {
              for (Object m : c.<List<?>>getArgument(0)) {
                shownErrors.add(((FormMessage) m).getMessage());
              }
              return form;
            })
        .when(form)
        .setErrors(anyList());
    when(context.form()).thenReturn(form);

    EventBuilder event = mock(EventBuilder.class, RETURNS_SELF);
    when(context.getEvent()).thenReturn(event);
    when(context.newEvent()).thenReturn(event);

    magicLink = mockStatic(MagicLink.class);
    magicLink
        .when(() -> MagicLink.sendOtpEmail(any(), any(), anyString(), any()))
        .thenAnswer(
            c -> {
              sentCodes.add(c.getArgument(2));
              return true;
            });
  }

  @AfterEach
  void tearDown() {
    magicLink.close();
    Time.setOffset(0);
  }

  private void authenticate() {
    new EmailOtpAuthenticator().authenticate(context);
  }

  private void resend() {
    shownErrors.clear();
    formParams.clear();
    formParams.putSingle(FORM_PARAM_RESEND, "");
    new EmailOtpAuthenticator().action(context);
  }

  private void submit(String code) {
    shownErrors.clear();
    formParams.clear();
    formParams.putSingle(FORM_PARAM_OTP_CODE, code);
    new EmailOtpAuthenticator().action(context);
  }

  private void waitOutCooldown() {
    Time.setOffset(Time.getOffset() + DEFAULT_RESEND_COOLDOWN_SECONDS + 1);
  }

  private static String wrongCodeFor(String code) {
    return code.equals("000000") ? "111111" : "000000";
  }

  @Test
  void resendWithinCooldownSendsNothingAndKeepsTheCode() {
    authenticate();
    assertEquals(1, sentCodes.size());
    String code = authNotes.get(USER_AUTH_NOTE_OTP_CODE);

    Time.setOffset(DEFAULT_RESEND_COOLDOWN_SECONDS - 1);
    resend();

    assertEquals(1, sentCodes.size(), "a resend inside the cooldown must not send an email");
    assertEquals(code, authNotes.get(USER_AUTH_NOTE_OTP_CODE), "the issued code stays valid");
    assertEquals(List.of(EmailOtpMessages.RESEND_COOLDOWN), shownErrors);

    submit(code);
    verify(context).success();
  }

  @Test
  void resendAfterCooldownSendsANewCode() {
    authenticate();
    submit(wrongCodeFor(sentCodes.get(0)));
    assertEquals("1", authNotes.get(USER_AUTH_NOTE_OTP_ATTEMPTS));

    waitOutCooldown();
    resend();

    assertEquals(2, sentCodes.size());
    assertEquals(sentCodes.get(1), authNotes.get(USER_AUTH_NOTE_OTP_CODE));
    assertNull(authNotes.get(USER_AUTH_NOTE_OTP_ATTEMPTS), "a new code gets its own guesses");
    assertTrue(shownErrors.isEmpty());

    submit(sentCodes.get(1));
    verify(context).success();
  }

  @Test
  void resendsBeyondTheMaximumAreRefused() {
    authenticate();
    for (int i = 0; i < DEFAULT_MAX_RESENDS; i++) {
      waitOutCooldown();
      resend();
      assertTrue(shownErrors.isEmpty());
    }
    assertEquals(1 + DEFAULT_MAX_RESENDS, sentCodes.size());
    String lastCode = authNotes.get(USER_AUTH_NOTE_OTP_CODE);

    waitOutCooldown();
    resend();

    assertEquals(1 + DEFAULT_MAX_RESENDS, sentCodes.size(), "no email beyond the maximum");
    assertEquals(List.of(EmailOtpMessages.TOO_MANY_RESENDS), shownErrors);
    assertEquals(lastCode, authNotes.get(USER_AUTH_NOTE_OTP_CODE), "the last code stays valid");

    submit(lastCode);
    verify(context).success();
  }

  @Test
  void maxResendsOfZeroAllowsNoResend() {
    config.put(MAX_RESENDS_CONFIG_PROPERTY, "0");
    authenticate();

    waitOutCooldown();
    resend();

    assertEquals(1, sentCodes.size());
    assertEquals(List.of(EmailOtpMessages.TOO_MANY_RESENDS), shownErrors);
  }

  @Test
  void reRunningAuthenticateDoesNotSendAgain() {
    authenticate();
    // Burn the code with wrong guesses, then come back to the step (e.g. a page refresh).
    for (int i = 0; i < DEFAULT_MAX_OTP_ATTEMPTS; i++) {
      submit(wrongCodeFor(sentCodes.get(0)));
    }
    assertNull(authNotes.get(USER_AUTH_NOTE_OTP_CODE));

    waitOutCooldown();
    authenticate();
    authenticate();

    assertEquals(1, sentCodes.size(), "only an explicit, limited resend may send another code");
  }

  @Test
  void theGuessBudgetCannotBeRefreshedIndefinitelyByResending() {
    authenticate();

    // Guess with every code's full budget, then ask for a new code, over and over.
    int liveGuesses = 0;
    for (int round = 0; round < ROUNDS; round++) {
      for (int i = 0; i < DEFAULT_MAX_OTP_ATTEMPTS; i++) {
        String current = authNotes.get(USER_AUTH_NOTE_OTP_CODE);
        int attempts =
            authNotes.containsKey(USER_AUTH_NOTE_OTP_ATTEMPTS)
                ? Integer.parseInt(authNotes.get(USER_AUTH_NOTE_OTP_ATTEMPTS))
                : 0;
        if (current != null && attempts < DEFAULT_MAX_OTP_ATTEMPTS) {
          liveGuesses++;
        }
        submit(wrongCodeFor(sentCodes.get(sentCodes.size() - 1)));
      }
      waitOutCooldown();
      resend();
    }

    assertEquals(1 + DEFAULT_MAX_RESENDS, sentCodes.size());
    assertEquals(DEFAULT_MAX_OTP_ATTEMPTS * (1 + DEFAULT_MAX_RESENDS), liveGuesses);

    // Every code has been burned and no new one is issued: even the right code fails now.
    String lastSent = sentCodes.get(sentCodes.size() - 1);
    submit(lastSent);
    verify(context, never()).success();
  }
}
