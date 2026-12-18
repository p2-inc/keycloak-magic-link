package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.FORM_PARAM_OTP_CODE;
import static io.phasetwo.keycloak.magic.auth.EmailOtpAuthenticator.USER_AUTH_NOTE_OTP_CODE;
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
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.sessions.AuthenticationSessionModel;

/**
 * Security probe for the passwordless browser login use case: Email OTP.
 *
 * <p>The code is a fixed 6-digit number — a 10^6 space. The only safe design is to cap the number of
 * guesses per issued code (lock out, or rotate the code) so it cannot be brute forced.
 *
 * <p>This locks in the safe behaviour: after a run of wrong codes the originally issued code is no
 * longer accepted. {@code EmailOtpAuthenticator} caps guesses per issued code (default 3,
 * configurable via {@code ext-magic-otp-max-attempts}); once the cap is reached the code is
 * invalidated and the login must start over, independent of the realm's brute-force detection. (Was
 * a finding: the code used to stay valid across unlimited guesses when realm brute-force was off.)
 */
class EmailOtpGuessCapProbeTest {

  private static final String ISSUED_CODE = "123456";
  private static final int WRONG_GUESSES = 20;

  private AuthenticationFlowContext context;
  private final Map<String, String> authNotes = new HashMap<>();
  private final MultivaluedMap<String, String> formParams = new MultivaluedHashMap<>();

  @BeforeEach
  void setUp() {
    context = mock(AuthenticationFlowContext.class);

    RealmModel realm = mock(RealmModel.class);
    // The realm's brute-force detection is OFF — the Keycloak default.
    when(realm.isBruteForceProtected()).thenReturn(false);
    when(context.getRealm()).thenReturn(realm);

    UserModel user = mock(UserModel.class);
    when(user.getEmail()).thenReturn("victim@example.com");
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

    HttpRequest request = mock(HttpRequest.class);
    when(request.getDecodedFormParameters()).thenReturn(formParams);
    when(context.getHttpRequest()).thenReturn(request);

    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setId("otp-execution-id");
    when(context.getExecution()).thenReturn(execution);

    LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
    when(form.createForm(anyString())).thenAnswer(c -> Response.ok().build());
    when(context.form()).thenReturn(form);

    EventBuilder event = mock(EventBuilder.class, RETURNS_SELF);
    when(context.getEvent()).thenReturn(event);
    when(context.newEvent()).thenReturn(event);

    // The code was already issued and emailed; this is the guessing phase.
    authNotes.put(USER_AUTH_NOTE_OTP_CODE, ISSUED_CODE);
  }

  @AfterEach
  void tearDown() {
    authNotes.clear();
    formParams.clear();
  }

  private void submit(String code) {
    formParams.clear();
    formParams.putSingle(FORM_PARAM_OTP_CODE, code);
    new EmailOtpAuthenticator().action(context);
  }

  @Test
  void theIssuedCodeIsRefusedAfterARunOfWrongGuesses() {
    for (int i = 0; i < WRONG_GUESSES; i++) {
      submit(String.format("%06d", i)); // never equals ISSUED_CODE
    }

    // An attacker who exhausts this many guesses should not then be able to use the real code.
    submit(ISSUED_CODE);

    verify(context, never()).success();
  }
}
