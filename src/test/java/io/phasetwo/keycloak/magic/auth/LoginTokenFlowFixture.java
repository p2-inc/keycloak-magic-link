package io.phasetwo.keycloak.magic.auth;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.phasetwo.keycloak.magic.auth.token.LoginToken;
import io.phasetwo.keycloak.magic.auth.token.LoginTokenKeys;
import io.phasetwo.keycloak.magic.auth.token.StatelessLoginToken;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.component.ComponentModel;
import org.keycloak.cookie.CookieProvider;
import org.keycloak.credential.CredentialModel;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeyManager;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakUriInfo;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RequiredActionProviderModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.SubjectCredentialManager;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;
import org.keycloak.models.UserSessionProvider;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

/**
 * An authentication flow reduced to what the Login Token authenticators touch: an authentication
 * session with real notes, a token store, a user directory and the browser's identity cookie.
 * Everything else is a mock that records what the authenticator decided.
 */
final class LoginTokenFlowFixture implements AutoCloseable {

  /** Header of the stand-in response that names the template a form was rendered from. */
  static final String TEMPLATE_HEADER = "X-Template";

  static final String REALM = "test";
  static final String CLIENT_ID = "app";
  static final String REDIRECT_URI = "https://app.example.com/callback";
  static final String TOP_LEVEL_FLOW_ID = "top-level-flow-id";
  static final String TOKEN_ID = "5d3f0b1c-6f43-4f7e-9a51-0d3b8f5f2a10";

  final AuthenticationFlowContext context = mock(AuthenticationFlowContext.class);
  final KeycloakSession session = mock(KeycloakSession.class);
  final RealmModel realm = mock(RealmModel.class);
  final AuthenticationSessionModel authSession = mock(AuthenticationSessionModel.class);
  final LoginFormsProvider form = mock(LoginFormsProvider.class, RETURNS_SELF);
  final CookieProvider cookies = mock(CookieProvider.class);
  final InMemorySingleUseObjects store = new InMemorySingleUseObjects();

  final Map<String, String> authNotes = new HashMap<>();
  final Map<String, String> clientNotes = new HashMap<>();
  final Map<String, String> userSessionNotes = new HashMap<>();
  final Map<String, Object> formAttributes = new HashMap<>();
  final MultivaluedMap<String, String> formParameters = new MultivaluedHashMap<>();

  private final Map<String, UserModel> users = new HashMap<>();
  private final MockedStatic<AuthenticationManager> authenticationManager;
  private UserModel signedIn;

  LoginTokenFlowFixture() {
    when(context.getSession()).thenReturn(session);
    when(context.getRealm()).thenReturn(realm);
    when(context.getAuthenticationSession()).thenReturn(authSession);
    when(context.form()).thenReturn(form);
    AuthenticationFlowModel topLevelFlow = new AuthenticationFlowModel();
    topLevelFlow.setId(TOP_LEVEL_FLOW_ID);
    when(context.getTopLevelFlow()).thenReturn(topLevelFlow);

    HttpRequest request = mock(HttpRequest.class);
    when(request.getDecodedFormParameters()).thenReturn(formParameters);
    when(context.getHttpRequest()).thenReturn(request);

    when(realm.getId()).thenReturn("realm-id");
    when(realm.getName()).thenReturn(REALM);
    when(realm.getRequiredActionProviderByAlias(StaleLoginGuard.PROVIDER_ID))
        .thenReturn(new RequiredActionProviderModel());
    when(realm.getAuthenticationExecutionsStream(any())).thenAnswer(call -> Stream.empty());
    when(realm.getComponentsStream(any(), any())).thenAnswer(call -> Stream.empty());

    when(session.getProvider(SingleUseObjectProvider.class)).thenReturn(store);
    when(session.getProvider(CookieProvider.class)).thenReturn(cookies);
    UserProvider userProvider = mock(UserProvider.class);
    when(userProvider.getUserById(any(), any())).thenAnswer(call -> users.get(call.getArgument(1)));
    when(userProvider.getFederatedIdentitiesStream(any(), any()))
        .thenAnswer(call -> Stream.empty());
    when(session.users()).thenReturn(userProvider);
    UserSessionProvider userSessions = mock(UserSessionProvider.class);
    when(userSessions.getUserSessionsStream(any(), any(UserModel.class)))
        .thenAnswer(call -> Stream.empty());
    when(userSessions.getOfflineUserSessionsStream(any(), any(UserModel.class)))
        .thenAnswer(call -> Stream.empty());
    when(session.sessions()).thenReturn(userSessions);
    when(context.getEvent()).thenReturn(mock(EventBuilder.class, RETURNS_SELF));
    KeycloakUriInfo uri = mock(KeycloakUriInfo.class);
    when(uri.getBaseUri()).thenReturn(URI.create("https://sso.example.com/"));
    KeycloakContext keycloakContext = mock(KeycloakContext.class);
    when(keycloakContext.getUri()).thenReturn(uri);
    when(session.getContext()).thenReturn(keycloakContext);

    ClientModel client = mock(ClientModel.class);
    when(client.getClientId()).thenReturn(CLIENT_ID);
    when(authSession.getClient()).thenReturn(client);
    when(authSession.getRedirectUri()).thenReturn(REDIRECT_URI);
    noteStore(authNotes, clientNotes, userSessionNotes);

    doAnswer(
            call -> {
              formAttributes.put(call.getArgument(0), call.getArgument(1));
              return form;
            })
        .when(form)
        .setAttribute(anyString(), any());
    when(form.createForm(anyString()))
        .thenAnswer(
            call -> Response.ok().header(TEMPLATE_HEADER, call.<String>getArgument(0)).build());

    authenticationManager = mockStatic(AuthenticationManager.class);
    authenticationManager
        .when(() -> AuthenticationManager.authenticateIdentityCookie(any(), any(), anyBoolean()))
        .thenAnswer(
            call ->
                signedIn == null
                    ? null
                    : new AuthenticationManager.AuthResult(signedIn, null, null, null));
  }

  private void noteStore(
      Map<String, String> auth, Map<String, String> client, Map<String, String> userSession) {
    when(authSession.getAuthNote(anyString())).thenAnswer(c -> auth.get(c.<String>getArgument(0)));
    doAnswer(c -> auth.put(c.getArgument(0), c.getArgument(1)))
        .when(authSession)
        .setAuthNote(anyString(), any());
    doAnswer(c -> auth.remove(c.<String>getArgument(0)))
        .when(authSession)
        .removeAuthNote(anyString());
    when(authSession.getClientNote(anyString()))
        .thenAnswer(c -> client.get(c.<String>getArgument(0)));
    doAnswer(c -> client.put(c.getArgument(0), c.getArgument(1)))
        .when(authSession)
        .setClientNote(anyString(), any());
    doAnswer(c -> client.remove(c.<String>getArgument(0)))
        .when(authSession)
        .removeClientNote(anyString());
    doAnswer(c -> userSession.put(c.getArgument(0), c.getArgument(1)))
        .when(authSession)
        .setUserSessionNote(anyString(), any());
  }

  // --- Arranging ------------------------------------------------------------------------------

  UserModel user(String id, String email) {
    UserModel user = mock(UserModel.class);
    when(user.getId()).thenReturn(id);
    when(user.getEmail()).thenReturn(email);
    when(user.getUsername()).thenReturn(id);
    when(user.isEnabled()).thenReturn(true);
    SubjectCredentialManager credentials = mock(SubjectCredentialManager.class);
    when(credentials.getStoredCredentialsStream()).thenAnswer(call -> Stream.empty());
    when(user.credentialManager()).thenReturn(credentials);
    users.put(id, user);
    return user;
  }

  /**
   * Gives {@code user} one stored password and returns the user's credential manager, to verify
   * whether the password was removed.
   */
  SubjectCredentialManager withStoredPassword(UserModel user, String credentialId) {
    CredentialModel password = new CredentialModel();
    password.setId(credentialId);
    password.setType("password");
    SubjectCredentialManager credentials = mock(SubjectCredentialManager.class);
    when(credentials.getStoredCredentialsStream()).thenAnswer(call -> Stream.of(password));
    when(user.credentialManager()).thenReturn(credentials);
    return credentials;
  }

  /** The browser already holds a session for {@code user}. */
  void signedInAs(UserModel user) {
    signedIn = user;
  }

  /** A legacy token for {@code user}, bound to this flow's client, valid for ten minutes. */
  Map<String, String> token(UserModel user) {
    Map<String, String> notes = new HashMap<>();
    notes.put(LoginToken.KEY_USER_ID, user.getId());
    notes.put(LoginToken.KEY_CLIENT_ID, CLIENT_ID);
    notes.put(LoginToken.KEY_EXPIRY, String.valueOf(System.currentTimeMillis() / 1000L + 600));
    notes.put(LoginToken.KEY_MAX_USES, "1");
    notes.put(LoginToken.KEY_LOA, "1");
    store.put(LoginTokenHelper.DATA_KEY_PREFIX + TOKEN_ID, 600, notes);
    return notes;
  }

  /**
   * A stateless token for {@code user} with the same properties as {@link #token}, sealed with a
   * key of the realm's {@code login-token} key provider.
   *
   * @return the token id, as it follows {@code lt:} in {@code login_hint}
   */
  String statelessToken(
      UserModel user, java.util.function.Consumer<StatelessLoginToken.Payload> edit) {
    byte[] secret = new byte[32];
    new java.security.SecureRandom().nextBytes(secret);
    javax.crypto.SecretKey key = new javax.crypto.spec.SecretKeySpec(secret, "AES");

    ComponentModel provider = new ComponentModel();
    provider.setId("key-provider-id");
    provider.setName(LoginTokenKeys.KEY_PROVIDER_NAME);
    when(realm.getComponentsStream(any(), any())).thenAnswer(call -> Stream.of(provider));
    KeyWrapper wrapper = new KeyWrapper();
    wrapper.setProviderId(provider.getId());
    wrapper.setProviderPriority(10);
    wrapper.setStatus(KeyStatus.ACTIVE);
    wrapper.setSecretKey(key);
    KeyManager keys = mock(KeyManager.class);
    when(keys.getKeysStream(any(), any(), any())).thenAnswer(call -> Stream.of(wrapper));
    when(session.keys()).thenReturn(keys);

    long now = System.currentTimeMillis() / 1000L;
    StatelessLoginToken.Payload payload =
        new StatelessLoginToken.Payload()
            .setUserId(user.getId())
            .setClientId(CLIENT_ID)
            .setIssuedAt(now)
            .setExpiry(now + 600)
            .setMaxUses(1)
            .setLoa(1);
    edit.accept(payload);
    return StatelessLoginToken.seal(key, realm.getId(), payload);
  }

  /** The authorization request carried {@code login_hint=lt:<token>}. */
  void loginHint(String tokenId) {
    clientNotes.put(OIDCLoginProtocol.LOGIN_HINT_PARAM, LoginTokenHelper.RESUME_PREFIX + tokenId);
  }

  /** The flow asks for these levels of authentication, each in a conditional sub-flow. */
  void flowHasConditionsForLevels(int... levels) {
    List<AuthenticationExecutionModel> conditions = new ArrayList<>();
    for (int level : levels) {
      AuthenticatorConfigModel config = new AuthenticatorConfigModel();
      config.setConfig(Map.of("loa-condition-level", String.valueOf(level), "loa-max-age", "300"));
      when(realm.getAuthenticatorConfigById("condition-" + level)).thenReturn(config);
      AuthenticationExecutionModel condition = new AuthenticationExecutionModel();
      condition.setAuthenticator("conditional-level-of-authentication");
      condition.setAuthenticatorConfig("condition-" + level);
      conditions.add(condition);
    }
    when(realm.getAuthenticationExecutionsStream(TOP_LEVEL_FLOW_ID))
        .thenAnswer(call -> conditions.stream());
  }

  void executionOption(String name, String value) {
    AuthenticatorConfigModel config = new AuthenticatorConfigModel();
    config.setConfig(new HashMap<>(Map.of(name, value)));
    when(context.getAuthenticatorConfig()).thenReturn(config);
  }

  void submit(String name, String value) {
    formParameters.putSingle(name, value);
  }

  // --- Observing ------------------------------------------------------------------------------

  /** The response the authenticator showed the browser. */
  Response challenge() {
    ArgumentCaptor<Response> response = ArgumentCaptor.forClass(Response.class);
    verify(context).challenge(response.capture());
    return response.getValue();
  }

  /** The template of the form the authenticator showed. */
  String shownForm() {
    return challenge().getHeaderString(TEMPLATE_HEADER);
  }

  /** Whether a redemption of the token was counted. */
  boolean useCounted() {
    return store.keys().contains(LoginTokenHelper.USED_KEY_PREFIX + TOKEN_ID);
  }

  @Override
  public void close() {
    authenticationManager.close();
  }

  /** Minimal {@link SingleUseObjectProvider} with the same put-if-absent semantics. */
  static final class InMemorySingleUseObjects implements SingleUseObjectProvider {
    private final Map<String, Map<String, String>> entries = new HashMap<>();

    Set<String> keys() {
      return Set.copyOf(entries.keySet());
    }

    @Override
    public void put(String key, long lifespanSeconds, Map<String, String> notes) {
      entries.put(key, notes);
    }

    @Override
    public Map<String, String> get(String key) {
      return entries.get(key);
    }

    @Override
    public Map<String, String> remove(String key) {
      return entries.remove(key);
    }

    @Override
    public boolean replace(String key, Map<String, String> notes) {
      return entries.replace(key, notes) != null;
    }

    @Override
    public boolean putIfAbsent(String key, long lifespanInSeconds) {
      return entries.putIfAbsent(key, Map.of()) == null;
    }

    @Override
    public boolean contains(String key) {
      return entries.containsKey(key);
    }

    @Override
    public void close() {}
  }
}
