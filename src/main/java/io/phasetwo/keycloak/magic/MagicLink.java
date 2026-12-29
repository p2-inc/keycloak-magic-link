package io.phasetwo.keycloak.magic;

import static org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME;
import static org.keycloak.models.utils.KeycloakModelUtils.findUserByNameOrEmail;

import com.google.common.base.Strings;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.Maps;
import io.phasetwo.keycloak.magic.auth.StaleLoginGuard;
import io.phasetwo.keycloak.magic.auth.magic.MagicLinkActionToken;
import io.phasetwo.keycloak.magic.auth.magic.MagicLinkAuthenticatorFactory;
import io.phasetwo.keycloak.magic.auth.magic.continuation.MagicLinkContinuationActionToken;
import jakarta.mail.internet.AddressException;
import jakarta.mail.internet.InternetAddress;
import jakarta.ws.rs.core.UriBuilder;
import jakarta.ws.rs.core.UriInfo;
import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.actiontoken.DefaultActionToken;
import org.keycloak.common.util.Time;
import org.keycloak.credential.CredentialModel;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.Constants;
import org.keycloak.models.FederatedIdentityModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakSessionTask;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.utils.RedirectUtils;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.services.Urls;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.services.resources.RealmsResource;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.util.TokenUtil;

/** common utilities for Magic Link authentication, used by the authenticator and resource */
@JBossLog
public final class MagicLink {

  private MagicLink() {}

  public static String MAGIC_LINK = "magic";
  public static String EMAIL_OTP = "email-otp";

  public static final String CREATE_NONEXISTENT_USER_CONFIG_PROPERTY =
      "ext-magic-create-nonexistent-user";
  public static final String EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY =
      "ext-magic-email-otp-subject-with-code";
  public static final String EMAIL_OTP_CANCEL_RETURNS_TO_APP_CONFIG_PROPERTY =
      "ext-magic-email-otp-cancel-returns-to-app";

  /**
   * Authenticator option, default {@code true}: when an email is verified for the first time,
   * first remove everything that could have been attached to the account before its owner proved
   * control of the address. See {@link #confirmEmailOwnership}.
   */
  public static final String RESET_CREDENTIALS_ON_VERIFY_CONFIG_PROPERTY =
      "ext-magic-reset-credentials-on-verify";

  /** {@link Details#REASON} of the event emitted when an account is reset before verification. */
  public static final String REASON_EMAIL_OWNERSHIP_CONFIRMED = "email_ownership_confirmed";

  public static final String DETAIL_REMOVED_CREDENTIAL_TYPES = "removed_credential_types";
  public static final String DETAIL_REMOVED_IDENTITY_PROVIDERS = "removed_identity_providers";
  public static final String DETAIL_REMOVED_USER_SESSIONS = "removed_user_sessions";
  public static final String DETAIL_REMOVED_OFFLINE_SESSIONS = "removed_offline_sessions";

  /** The admin-console definition of {@link #RESET_CREDENTIALS_ON_VERIFY_CONFIG_PROPERTY}. */
  public static ProviderConfigProperty resetCredentialsOnVerifyProperty() {
    ProviderConfigProperty property = new ProviderConfigProperty();
    property.setType(ProviderConfigProperty.BOOLEAN_TYPE);
    property.setName(RESET_CREDENTIALS_ON_VERIFY_CONFIG_PROPERTY);
    property.setLabel("Reset credentials on first email verification");
    property.setHelpText(
        "When this login verifies the user's email for the first time, first remove the user's"
            + " password and other stored credentials, identity provider links and sessions. They"
            + " were set before anyone proved control of the address, possibly by someone else."
            + " Turn off only if unverified users are provisioned with credentials you trust (for"
            + " example migrated users with imported passwords).");
    property.setDefaultValue(true);
    return property;
  }

  /**
   * Marks the user's email as verified because the current login proved control of the address.
   * This is the only place the extension confers "verified"; callers keep their own check that the
   * proof was for the address the account has now.
   *
   * <p>Does nothing when the email is already verified. Otherwise everything attached to the
   * account so far was put there before its owner was known: anyone can register an account for an
   * address they do not control and give it a password. Unless {@code resetCredentials} is {@code
   * false}, the account is therefore stripped before it is verified:
   *
   * <ul>
   *   <li>every credential stored by Keycloak (password, OTP, WebAuthn, recovery codes).
   *       Credentials held by a user federation provider such as LDAP are not touched;
   *   <li>every identity provider link;
   *   <li>every online and offline session.
   * </ul>
   *
   * <p>No {@code UPDATE_PASSWORD} is added to the user: a required action on the user is offered to
   * every session of that user, including one opened with the credential just removed.
   *
   * <p>A browser login that passed its credential check before the reset and is waiting on a
   * required action is not reached by the removal. {@link StaleLoginGuard} fails it when it
   * continues; this method records the reset for it, marks {@code provingSession} as exempt and
   * makes sure the guard is registered in the realm.
   *
   * <p>Emits a {@code REMOVE_CREDENTIAL} event listing what was removed (only when something was)
   * and a {@code VERIFY_EMAIL} event, both cloned from {@code event}.
   *
   * @param provingSession the authentication session of the login that proved control of the
   *     mailbox
   * @param resetCredentials {@code false} only verifies; for realms that provision unverified users
   *     with credentials they trust
   * @return {@code true} if the email was not verified before
   */
  public static boolean confirmEmailOwnership(
      KeycloakSession session,
      RealmModel realm,
      UserModel user,
      EventBuilder event,
      AuthenticationSessionModel provingSession,
      boolean resetCredentials) {
    StaleLoginGuard.ensureRegistered(session, realm);
    StaleLoginGuard.markProven(provingSession, user);
    if (user.isEmailVerified()) {
      return false;
    }
    if (resetCredentials) {
      resetUnprovenAccount(session, realm, user, event);
    }
    user.setEmailVerified(true);
    event
        .clone()
        .event(EventType.VERIFY_EMAIL)
        .user(user)
        .detail(Details.EMAIL, user.getEmail())
        .success();
    return true;
  }

  private static void resetUnprovenAccount(
      KeycloakSession session, RealmModel realm, UserModel user, EventBuilder event) {
    // Stored credentials only: for a federated user these are the ones Keycloak keeps itself, the
    // user storage provider's own (an LDAP password) are not in this stream.
    List<CredentialModel> credentials =
        user.credentialManager().getStoredCredentialsStream().collect(Collectors.toList());
    credentials.forEach(c -> user.credentialManager().removeStoredCredentialById(c.getId()));

    List<String> identityProviders =
        session
            .users()
            .getFederatedIdentitiesStream(realm, user)
            .map(FederatedIdentityModel::getIdentityProvider)
            .collect(Collectors.toList());
    identityProviders.forEach(idp -> session.users().removeFederatedIdentity(realm, user, idp));

    // removeUserSessions(realm, user) covers online sessions only.
    long userSessions = session.sessions().getUserSessionsStream(realm, user).count();
    if (userSessions > 0) {
      session.sessions().removeUserSessions(realm, user);
    }
    List<UserSessionModel> offlineSessions =
        session.sessions().getOfflineUserSessionsStream(realm, user).collect(Collectors.toList());
    offlineSessions.forEach(s -> session.sessions().removeOfflineUserSession(realm, s));

    if (credentials.isEmpty()
        && identityProviders.isEmpty()
        && userSessions == 0
        && offlineSessions.isEmpty()) {
      return;
    }

    StaleLoginGuard.recordReset(session, realm, user);

    String credentialTypes =
        credentials.stream()
            .map(CredentialModel::getType)
            .filter(Objects::nonNull)
            .sorted()
            .collect(Collectors.joining(","));
    String providers = identityProviders.stream().sorted().collect(Collectors.joining(","));
    log.infof(
        "Email of user %s verified for the first time; removed what was set before: credentials"
            + " [%s], identity provider links [%s], %d session(s), %d offline session(s)",
        user.getId(), credentialTypes, providers, userSessions, offlineSessions.size());
    event
        .clone()
        .event(EventType.REMOVE_CREDENTIAL)
        .user(user)
        .detail(Details.REASON, REASON_EMAIL_OWNERSHIP_CONFIRMED)
        .detail(Details.EMAIL, user.getEmail())
        .detail(DETAIL_REMOVED_CREDENTIAL_TYPES, credentialTypes)
        .detail(DETAIL_REMOVED_IDENTITY_PROVIDERS, providers)
        .detail(DETAIL_REMOVED_USER_SESSIONS, String.valueOf(userSessions))
        .detail(DETAIL_REMOVED_OFFLINE_SESSIONS, String.valueOf(offlineSessions.size()))
        .success();
  }

  public static Consumer<UserModel> registerEvent(
      final EventBuilder event, String authenticatorName) {
    return new Consumer<UserModel>() {
      @Override
      public void accept(UserModel user) {
        event
            .event(EventType.REGISTER)
            .detail(Details.REGISTER_METHOD, authenticatorName)
            .detail(Details.USERNAME, user.getUsername())
            .detail(Details.EMAIL, user.getEmail())
            .user(user)
            .success();
      }
    };
  }

  public static UserModel getOrCreate(
      KeycloakSession session,
      RealmModel realm,
      String email,
      boolean forceCreate,
      boolean updateProfile,
      boolean updatePassword) {
    return getOrCreate(session, realm, email, forceCreate, updateProfile, updatePassword, null);
  }

  public static UserModel findUser(
      KeycloakSession session, RealmModel realm, String emailOrUsername) {
    // username or email is required, if not provided or empty, exit early and return null
    if (trimToNull(emailOrUsername) == null) {
      return null;
    }

    return findUserByNameOrEmail(session, realm, emailOrUsername);
  }

  public static UserModel getOrCreate(
      KeycloakSession session,
      RealmModel realm,
      String emailOrUsername,
      boolean forceCreate,
      boolean updateProfile,
      boolean updatePassword,
      Consumer<UserModel> onNew) {

    UserModel user = findUser(session, realm, emailOrUsername);
    // If the user does not exist, we create it ONLY if forceCreate is true
    if (user == null && forceCreate) {
      user = session.users().addUser(realm, emailOrUsername);
      user.setEnabled(true);

      if (MagicLink.isValidEmail(emailOrUsername)) {
        user.setEmail(emailOrUsername);
      }

      if (onNew != null) {
        onNew.accept(user);
      }
      if (updatePassword) {
        user.addRequiredAction(UserModel.RequiredAction.UPDATE_PASSWORD);
      }
      if (updateProfile) {
        user.addRequiredAction(UserModel.RequiredAction.UPDATE_PROFILE);
      }
    }

    return user;
  }

  public static MagicLinkContinuationActionToken createExpandedActionToken(
      UserModel user, String clientId, int validityInSecs, AuthenticationSessionModel authSession) {
    log.debugf(
        "Attempting MagicLinkContinuationAuthenticator for %s, %s, %s, %s",
        user.getEmail(), clientId, authSession.getParentSession().getId(), authSession.getTabId());

    String nonce = authSession.getClientNote(OIDCLoginProtocol.NONCE_PARAM);
    int absoluteExpirationInSecs = Time.currentTime() + validityInSecs;
    MagicLinkContinuationActionToken token =
        new MagicLinkContinuationActionToken(
            user.getId(),
            absoluteExpirationInSecs,
            clientId,
            nonce,
            authSession.getParentSession().getId(),
            authSession.getTabId(),
            authSession.getRedirectUri());
    return token;
  }

  /** SPI ({@code realm-restapi-extension}) and provider ({@code magic-link}) of the option below. */
  static final String[] ADMIN_REALM_OPTION_SCOPE = {"realm-restapi-extension", "magic-link"};

  /**
   * Provider option that allows magic links for the admin ({@code master}) realm: {@code
   * --spi-realm-restapi-extension--magic-link--allow-admin-realm=true}. Off by default. A magic
   * link for the admin realm signs a user in to the server's administration, so turn it on only
   * when the callers who can request links there are trusted with that.
   */
  static final String ALLOW_ADMIN_REALM_OPTION = "allow-admin-realm";

  static boolean isAdminRealmAllowed() {
    return Config.scope(ADMIN_REALM_OPTION_SCOPE).getBoolean(ALLOW_ADMIN_REALM_OPTION, false);
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user,
      String clientId,
      OptionalInt validity,
      Boolean rememberMe,
      AuthenticationSessionModel authSession,
      Boolean isActionTokenPersistent) {
    String redirectUri = authSession.getRedirectUri();
    String scope = authSession.getClientNote(OIDCLoginProtocol.SCOPE_PARAM);
    String state = authSession.getClientNote(OIDCLoginProtocol.STATE_PARAM);
    String nonce = authSession.getClientNote(OIDCLoginProtocol.NONCE_PARAM);
    String codeChallenge = authSession.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_PARAM);
    String codeChallengeMethod =
        authSession.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_METHOD_PARAM);
    String responseMode = authSession.getClientNote(OIDCLoginProtocol.RESPONSE_MODE_PARAM);
    log.debugf(
        "Attempting MagicLinkAuthenticator for %s, %s, %s", user.getEmail(), clientId, redirectUri);
    log.debugf(
        "MagicLinkAuthenticator extra vars %s %s %s %b %s",
        scope, state, nonce, rememberMe, responseMode);
    return createActionToken(
        user,
        clientId,
        redirectUri,
        validity,
        scope,
        nonce,
        state,
        codeChallenge,
        codeChallengeMethod,
        rememberMe,
        isActionTokenPersistent,
        responseMode);
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user,
      String clientId,
      String redirectUri,
      OptionalInt validity,
      String scope,
      String nonce,
      String state,
      String codeChallenge,
      String codeChallengeMethod,
      Boolean rememberMe) {
    return createActionToken(
        user,
        clientId,
        redirectUri,
        validity,
        scope,
        nonce,
        state,
        codeChallenge,
        codeChallengeMethod,
        rememberMe,
        true,
        null);
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user,
      String clientId,
      String redirectUri,
      OptionalInt validity,
      String scope,
      String nonce,
      String state,
      String codeChallenge,
      String codeChallengeMethod,
      Boolean rememberMe,
      Boolean isActionTokenPersistent,
      String responseMode) {
    // build the action token
    int validityInSecs = validity.orElse(60 * 60 * 24); // 1 day
    int absoluteExpirationInSecs = Time.currentTime() + validityInSecs;
    MagicLinkActionToken token =
        new MagicLinkActionToken(
            user.getId(),
            absoluteExpirationInSecs,
            clientId,
            redirectUri,
            scope,
            nonce,
            state,
            codeChallenge,
            codeChallengeMethod,
            rememberMe,
            isActionTokenPersistent,
            responseMode);
    // Bind the link to the address it was minted for, so redemption can refuse to verify a
    // different email the account may have been changed to afterwards.
    token.setEmail(user.getEmail());
    return token;
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user, String clientId, String redirectUri, OptionalInt validity) {
    return createActionToken(
        user, clientId, redirectUri, validity, null, null, null, null, null, false, true, null);
  }

  public static String linkFromActionToken(
      KeycloakSession session, RealmModel realm, DefaultActionToken token) {
    UriInfo uriInfo = session.getContext().getUri();

    // This is a workaround for situations where the realm you are using to call this (e.g. master)
    // is different than the one you are generating the action token for. Because the
    // SignatureProvider
    // assumes the value that is set in session.getContext().getRealm() has the keys it should use,
    // we
    // need to temporarily reset it
    RealmModel r = session.getContext().getRealm();
    log.debugf("realm %s session.context.realm %s", realm.getName(), r.getName());
    // Because of the risk, throw an exception for master realm, unless explicitly allowed.
    if (Config.getAdminRealm().equals(realm.getName()) && !isAdminRealmAllowed()) {
      throw new IllegalStateException(
          String.format("Magic links not allowed for %s realm", Config.getAdminRealm()));
    }
    session.getContext().setRealm(realm);

    UriBuilder builder =
        actionTokenBuilder(
            uriInfo.getBaseUri(), token.serialize(session, realm, uriInfo), token.getIssuedFor());

    // and then set it back
    session.getContext().setRealm(r);
    return builder.build(realm.getName()).toString();
  }

  public static boolean validateRedirectUri(
      KeycloakSession session, String redirectUri, ClientModel client) {
    String redirect = RedirectUtils.verifyRedirectUri(session, redirectUri, client);
    log.debugf("Redirect after verify %s -> %s", redirectUri, redirect);
    return (redirectUri.equals(redirect));
  }

  private static UriBuilder actionTokenBuilder(URI baseUri, String tokenString, String clientId) {
    log.debugf("baseUri: %s, tokenString: %s, clientId: %s", baseUri, tokenString, clientId);
    return Urls.realmBase(baseUri)
        .path(RealmsResource.class, "getLoginActionsService")
        .path(LoginActionsService.class, "executeActionToken")
        .queryParam(Constants.KEY, tokenString)
        .queryParam(Constants.CLIENT_ID, clientId);
  }

  public static boolean sendMagicLinkEmail(KeycloakSession session, UserModel user, String link) {
    RealmModel realm = session.getContext().getRealm();
    ClientModel client = session.getContext().getClient();
    try {
      EmailTemplateProvider emailTemplateProvider =
          session.getProvider(EmailTemplateProvider.class);
      String realmName = getRealmName(realm);
      String clientName = getClientName(client);
      String clientId = client.getClientId();
      List<Object> subjAttr = ImmutableList.of(realmName, clientName);
      Map<String, Object> bodyAttr = Maps.newHashMap();
      bodyAttr.put("realmName", realmName);
      bodyAttr.put("clientName", clientName);
      bodyAttr.put("clientId", clientId);
      bodyAttr.put("magicLink", link);
      emailTemplateProvider
          .setRealm(realm)
          .setUser(user)
          .setAttribute("realmName", realmName)
          .setAttribute("clientName", clientName)
          .setAttribute("clientId", clientId)
          .send("magicLinkSubject", subjAttr, "magic-link-email.ftl", bodyAttr);
      return true;
    } catch (EmailException e) {
      log.error("Failed to send magic link email", e);
    }
    return false;
  }

  public static boolean sendMagicLinkContinuationEmail(
      KeycloakSession session, UserModel user, String link) {
    RealmModel realm = session.getContext().getRealm();
    ClientModel client = session.getContext().getClient();
    try {
      EmailTemplateProvider emailTemplateProvider =
          session.getProvider(EmailTemplateProvider.class);
      String realmName = getRealmName(realm);
      String clientName = getClientName(client);
      String clientId = client.getClientId();
      List<Object> subjAttr = ImmutableList.of(realmName, clientName);
      Map<String, Object> bodyAttr = Maps.newHashMap();
      bodyAttr.put("realmName", realmName);
      bodyAttr.put("clientName", clientName);
      bodyAttr.put("clientId", clientId);
      bodyAttr.put("magicLink", link);
      emailTemplateProvider
          .setRealm(realm)
          .setUser(user)
          .setAttribute("realmName", realmName)
          .setAttribute("clientName", clientName)
          .setAttribute("clientId", clientId)
          .send(
              "magicLinkContinuationSubject",
              subjAttr,
              "magic-link-continuation-email.ftl",
              bodyAttr);
      return true;
    } catch (EmailException e) {
      log.error("Failed to send magic link continuation email", e);
    }
    return false;
  }

  public static boolean sendOtpEmail(
      KeycloakSession session, UserModel user, String code, Boolean subjectWithCode) {
    RealmModel realm = session.getContext().getRealm();
    ClientModel client = session.getContext().getClient();
    try {
      EmailTemplateProvider emailTemplateProvider =
          session.getProvider(EmailTemplateProvider.class);
      String realmName = getRealmName(realm);
      String clientName = getClientName(client);
      List<Object> subjAttr = ImmutableList.of(realmName, clientName, code);
      Map<String, Object> bodyAttr = Maps.newHashMap();
      bodyAttr.put("code", code);
      String subjectFormatKey = subjectWithCode ? "otpSubjectWithCode" : "otpSubject";
      emailTemplateProvider
          .setRealm(realm)
          .setUser(user)
          .setAttribute("realmName", realmName)
          .setAttribute("clientName", clientName)
          .send(subjectFormatKey, subjAttr, "otp-email.ftl", bodyAttr);
      return true;
    } catch (EmailException e) {
      log.error("Failed to send otp mail", e);
    }
    return false;
  }

  public static String getRealmName(RealmModel realm) {
    return Strings.isNullOrEmpty(realm.getDisplayName()) ? realm.getName() : realm.getDisplayName();
  }

  public static String getClientName(ClientModel client) {
    return Strings.isNullOrEmpty(client.getName()) ? client.getClientId() : client.getName();
  }

  public static final String MAGIC_LINK_AUTH_FLOW_ALIAS = "magic link";
  public static final String COOKIE_PROVIDER_ID =
      org.keycloak.authentication.authenticators.browser.CookieAuthenticatorFactory.PROVIDER_ID;
  public static final String IDP_REDIRECTOR_PROVIDER_ID =
      org.keycloak.authentication.authenticators.browser.IdentityProviderAuthenticatorFactory
          .PROVIDER_ID;
  public static final String MAGIC_LINK_PROVIDER_ID = MagicLinkAuthenticatorFactory.PROVIDER_ID;

  public static void realmPostCreate(
      KeycloakSessionFactory factory, RealmModel.RealmPostCreateEvent event) {
    setupDefaultFlow(event.getKeycloakSession(), event.getCreatedRealm());
  }

  public static void realmPostCreateInTransaction(
      KeycloakSessionFactory factory, RealmModel.RealmPostCreateEvent event) {
    final String name = event.getCreatedRealm().getName();
    KeycloakModelUtils.runJobInTransaction(
        factory,
        new KeycloakSessionTask() {
          @Override
          public void run(KeycloakSession session) {
            try {
              setupDefaultFlow(session, session.realms().getRealmByName(name));
            } catch (Exception e) {
              log.warn("Error setting up default magic link flow", e);
            }
          }
        });
  }

  public static void setupDefaultFlow(KeycloakSession session, RealmModel realm) {
    AuthenticationFlowModel flow = realm.getFlowByAlias(MAGIC_LINK_AUTH_FLOW_ALIAS);
    if (flow != null) {
      log.infof("%s flow exists. Skipping.", MAGIC_LINK_AUTH_FLOW_ALIAS);
      return;
    }

    log.infof("creating built-in auth flow for %s", MAGIC_LINK_AUTH_FLOW_ALIAS);
    flow = new AuthenticationFlowModel();
    flow.setAlias(MAGIC_LINK_AUTH_FLOW_ALIAS);
    flow.setBuiltIn(true);
    flow.setProviderId("basic-flow");
    flow.setDescription("Simple magic link authentication flow.");
    flow.setTopLevel(true);
    flow = realm.addAuthenticationFlow(flow);

    // cookie
    addExecutionToFlow(
        session,
        realm,
        flow,
        COOKIE_PROVIDER_ID,
        AuthenticationExecutionModel.Requirement.ALTERNATIVE);
    // kerberos?
    // identity provider redirector
    addExecutionToFlow(
        session,
        realm,
        flow,
        IDP_REDIRECTOR_PROVIDER_ID,
        AuthenticationExecutionModel.Requirement.ALTERNATIVE);

    // forms
    AuthenticationFlowModel forms = new AuthenticationFlowModel();
    forms.setAlias(String.format("%s %s", MAGIC_LINK_AUTH_FLOW_ALIAS, "forms"));
    forms.setProviderId("basic-flow");
    forms.setDescription("Forms for simple magic link authentication flow.");
    forms.setTopLevel(false);
    forms = realm.addAuthenticationFlow(forms);

    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setParentFlow(flow.getId());
    execution.setFlowId(forms.getId());
    execution.setRequirement(AuthenticationExecutionModel.Requirement.ALTERNATIVE);
    execution.setAuthenticatorFlow(true);
    execution.setPriority(getNextPriority(realm, flow));
    execution = realm.addAuthenticatorExecution(execution);

    addExecutionToFlow(
        session,
        realm,
        forms,
        MAGIC_LINK_PROVIDER_ID,
        AuthenticationExecutionModel.Requirement.REQUIRED);
  }

  private static int getNextPriority(RealmModel realm, AuthenticationFlowModel parentFlow) {
    List<AuthenticationExecutionModel> executions =
        realm.getAuthenticationExecutionsStream(parentFlow.getId()).collect(Collectors.toList());
    return executions.isEmpty() ? 0 : executions.get(executions.size() - 1).getPriority() + 1;
  }

  private static void addExecutionToFlow(
      KeycloakSession session,
      RealmModel realm,
      AuthenticationFlowModel flow,
      String providerId,
      AuthenticationExecutionModel.Requirement requirement) {
    boolean hasExecution =
        realm
                .getAuthenticationExecutionsStream(flow.getId())
                .filter(e -> providerId.equals(e.getAuthenticator()))
                .count()
            > 0;

    if (!hasExecution) {
      log.infof("adding execution %s for auth flow for %s", providerId, flow.getAlias());
      ProviderFactory f =
          session.getKeycloakSessionFactory().getProviderFactory(Authenticator.class, providerId);
      AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
      execution.setParentFlow(flow.getId());
      execution.setRequirement(requirement);
      execution.setAuthenticatorFlow(false);
      execution.setAuthenticator(providerId);
      execution = realm.addAuthenticatorExecution(execution);
    }
  }

  public static boolean isValidEmail(String email) {
    if (email == null) {
      return false;
    }
    try {
      InternetAddress a = new InternetAddress(email);
      a.validate();
      return true;
    } catch (AddressException e) {
      return false;
    }
  }

  public static String getAttemptedUsername(AuthenticationFlowContext context) {
    if (context.getUser() != null && context.getUser().getEmail() != null) {
      return context.getUser().getEmail();
    }
    String username =
        trimToNull(context.getAuthenticationSession().getAuthNote(ATTEMPTED_USERNAME));
    if (username != null) {
      if (MagicLink.isValidEmail(username)) {
        return username;
      }
      UserModel user = context.getSession().users().getUserByUsername(context.getRealm(), username);
      if (user != null && user.getEmail() != null) {
        return user.getEmail();
      }
    }
    return null;
  }

  /**
   * Whether the current request is passive ({@code prompt=none}). Keycloak runs passive requests
   * without telling the authenticators, and only turns a challenge into {@code login_required}
   * after the authenticator returns, so authenticators must check this before any side effect
   * (sending an email, creating a user). Same test as Keycloak's {@code AuthorizationEndpoint}.
   * SAML {@code IsPassive} leaves no trace on the authentication session and is not detected.
   */
  public static boolean isPassive(AuthenticationFlowContext context) {
    return TokenUtil.hasPrompt(
        context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.PROMPT_PARAM),
        OIDCLoginProtocol.PROMPT_VALUE_NONE);
  }

  public static String trimToNull(final String s) {
    if (s == null) {
      return null;
    }
    String trimmed = s.trim();
    if ("".equalsIgnoreCase(trimmed)) trimmed = null;
    return trimmed;
  }
}
