package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.FORM_PARAM_OTP_CODE;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.RESEND_COOLDOWN_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.RESEND_SAME_CODE_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.USER_AUTH_NOTE_OTP_ATTEMPTS;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.USER_AUTH_NOTE_OTP_CODE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * What "Resend" does to the issued code and to the count of wrong guesses made against it, with
 * the "Resend the same code" option ({@code ext-magic-otp-resend-same-code}) on and off.
 *
 * <p>The realm's brute-force detection is off, so the authenticator's own cap on guesses per
 * issued code applies (the default of {@value EmailOtpAuthenticator#DEFAULT_MAX_OTP_ATTEMPTS}).
 */
class EmailOtpResendTest {

  /** Not six digits, so a newly generated code can never be equal to it. */
  private static final String ISSUED_CODE = "issued";

  private static final String WRONG_CODE = "wrong";

  private AuthenticationFlowContext context;
  private final Map<String, String> authNotes = new HashMap<>();
  private final Map<String, String> config = new HashMap<>();
  private final MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();

  /** The code of every email sent, in the order sent. */
  private final List<String> emailedCodes = new ArrayList<>();

  @BeforeEach
  void setUp() throws Exception {
    context = mock(AuthenticationFlowContext.class);

    RealmModel realm = mock(RealmModel.class);
    when(realm.isBruteForceProtected()).thenReturn(false);
    when(realm.getName()).thenReturn("realm");
    when(context.getRealm()).thenReturn(realm);

    UserModel user = mock(UserModel.class);
    when(user.getEmail()).thenReturn("user@example.com");
    when(user.isEmailVerified()).thenReturn(true);
    when(context.getUser()).thenReturn(user);

    AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
    when(authSession.getAuthenticatedUser()).thenReturn(user);
    doAnswer(c -> authNotes.get(c.<String>getArgument(0)))
        .when(authSession)
        .getAuthNote(anyString());
    doAnswer(c -> authNotes.put(c.getArgument(0), c.getArgument(1)))
        .when(authSession)
        .setAuthNote(anyString(), anyString());
    doAnswer(c -> authNotes.remove(c.<String>getArgument(0)))
        .when(authSession)
        .removeAuthNote(anyString());
    when(context.getAuthenticationSession()).thenReturn(authSession);

    HttpRequest request = mock(HttpRequest.class);
    when(request.getDecodedFormParameters()).thenReturn(formParams);
    when(context.getHttpRequest()).thenReturn(request);

    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setId("otp-execution-id");
    when(context.getExecution()).thenReturn(execution);

    AuthenticatorConfigModel configModel = new AuthenticatorConfigModel();
    configModel.setConfig(config);
    when(context.getAuthenticatorConfig()).thenReturn(configModel);

    LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
    when(form.createForm(anyString())).thenAnswer(c -> Response.ok().build());
    when(form.createErrorPage(any())).thenAnswer(c -> Response.status(403).build());
    when(context.form()).thenReturn(form);

    EventBuilder event = mock(EventBuilder.class, RETURNS_SELF);
    when(context.getEvent()).thenReturn(event);
    when(context.newEvent()).thenReturn(event);

    // Where MagicLink.sendOtpEmail sends its emails.
    ClientModel client = mock(ClientModel.class);
    when(client.getClientId()).thenReturn("client");
    KeycloakContext keycloakContext = mock(KeycloakContext.class);
    when(keycloakContext.getRealm()).thenReturn(realm);
    when(keycloakContext.getClient()).thenReturn(client);
    EmailTemplateProvider email = mock(EmailTemplateProvider.class, RETURNS_SELF);
    doAnswer(c -> emailedCodes.add((String) c.<Map<String, Object>>getArgument(3).get("code")))
        .when(email)
        .send(anyString(), anyList(), anyString(), anyMap());
    KeycloakSession session = mock(KeycloakSession.class);
    when(session.getContext()).thenReturn(keycloakContext);
    when(session.getProvider(EmailTemplateProvider.class)).thenReturn(email);
    when(context.getSession()).thenReturn(session);

    // The resend limits are not the subject here: no waiting between resends.
    config.put(RESEND_COOLDOWN_CONFIG_PROPERTY, "0");

    // The first code was already issued and emailed.
    authNotes.put(USER_AUTH_NOTE_OTP_CODE, ISSUED_CODE);
  }

  private void resendSameCode(boolean on) {
    config.put(RESEND_SAME_CODE_CONFIG_PROPERTY, String.valueOf(on));
  }

  private void submit(String code) {
    formParams.clear();
    formParams.putSingle(FORM_PARAM_OTP_CODE, code);
    new EmailOtpAuthenticator().action(context);
  }

  private void resend() {
    formParams.clear();
    formParams.putSingle("resend", "Resend");
    new EmailOtpAuthenticator().action(context);
  }

  @Test
  void byDefaultResendIssuesANewCodeAndTheEarlierOneStopsWorking() {
    resend();

    String newCode = authNotes.get(USER_AUTH_NOTE_OTP_CODE);
    assertNotEquals(ISSUED_CODE, newCode);
    assertEquals(List.of(newCode), emailedCodes);

    submit(ISSUED_CODE);
    verify(context, never()).success();

    submit(newCode);
    verify(context).success();
  }

  @Test
  void resendSameCodeEmailsTheIssuedCodeAgainAndItKeepsWorking() {
    resendSameCode(true);

    resend();
    resend();

    assertEquals(List.of(ISSUED_CODE, ISSUED_CODE), emailedCodes);
    assertEquals(ISSUED_CODE, authNotes.get(USER_AUTH_NOTE_OTP_CODE));

    submit(ISSUED_CODE);
    verify(context).success();
  }

  @Test
  void resendSameCodeExplicitlyOffBehavesLikeTheDefault() {
    resendSameCode(false);

    resend();

    assertNotEquals(ISSUED_CODE, authNotes.get(USER_AUTH_NOTE_OTP_CODE));
    assertEquals(List.of(authNotes.get(USER_AUTH_NOTE_OTP_CODE)), emailedCodes);
  }

  /**
   * The code does not change, so resending it must not hand out a new run of guesses: otherwise
   * "guess, resend, guess, resend" would try the whole 10^6 space against one code.
   */
  @Test
  void resendSameCodeKeepsTheWrongGuessesAlreadyMade() {
    resendSameCode(true);

    submit(WRONG_CODE);
    submit(WRONG_CODE);
    resend();
    assertEquals("2", authNotes.get(USER_AUTH_NOTE_OTP_ATTEMPTS));

    // The third wrong guess reaches the default cap and burns the code.
    submit(WRONG_CODE);
    assertNull(authNotes.get(USER_AUTH_NOTE_OTP_CODE));

    submit(ISSUED_CODE);
    verify(context, never()).success();
  }

  /** Unchanged: a new code comes with a new run of guesses. */
  @Test
  void byDefaultResendStartsANewRunOfGuessesForTheNewCode() {
    submit(WRONG_CODE);
    submit(WRONG_CODE);
    resend();
    assertNull(authNotes.get(USER_AUTH_NOTE_OTP_ATTEMPTS));

    submit(WRONG_CODE);
    submit(WRONG_CODE);
    submit(authNotes.get(USER_AUTH_NOTE_OTP_CODE));
    verify(context).success();
  }
}
