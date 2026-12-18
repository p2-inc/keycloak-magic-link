package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.AUTH_SESSION_ID;

import io.phasetwo.keycloak.magic.auth.model.MagicLinkContinuationBean;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.actiontoken.AbstractActionTokenHandler;
import org.keycloak.authentication.actiontoken.ActionTokenContext;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.AuthenticationSessionProvider;
import org.keycloak.sessions.RootAuthenticationSessionModel;

/**
 * Handles the GET of the magic link continuation action token.
 *
 * <p>Clicking the emailed link does NOT by itself confirm the waiting login: a bare GET is performed
 * by mail scanners, link-preview bots and unwitting clicks, and would otherwise hand an attacker who
 * initiated the login a session as the victim. Instead this renders an approval page whose form POSTs
 * the token key (proof of inbox control) to the continuation confirm endpoint, which is where the
 * session is actually confirmed. See {@link MagicLinkContinuationStatusProvider#confirm}.
 */
@JBossLog
public class MagicLinkContinuationLinkActionTokenHandler
    extends AbstractActionTokenHandler<MagicLinkContinuationActionToken> {

  public MagicLinkContinuationLinkActionTokenHandler() {
    super(
        MagicLinkContinuationActionToken.TOKEN_TYPE,
        MagicLinkContinuationActionToken.class,
        Messages.INVALID_REQUEST,
        EventType.EXECUTE_ACTION_TOKEN,
        Errors.INVALID_REQUEST);
  }

  @Override
  public Response handleToken(
      MagicLinkContinuationActionToken token,
      ActionTokenContext<MagicLinkContinuationActionToken> tokenContext) {
    log.debugf("HandleToken for iss:%s, user:%s", token.getIssuedFor(), token.getUserId());

    final AuthenticationSessionModel authSession = tokenContext.getAuthenticationSession();
    final ClientModel client = authSession.getClient();
    KeycloakSession session = tokenContext.getSession();
    AuthenticationSessionProvider provider = session.authenticationSessions();
    RootAuthenticationSessionModel rootAuthenticationSession =
        provider.getRootAuthenticationSession(tokenContext.getRealm(), token.getSessionId());
    LoginFormsProvider loginFormsProvider = session.getProvider(LoginFormsProvider.class);

    if (rootAuthenticationSession != null) {
      AuthenticationSessionModel authenticationFlowSession =
          rootAuthenticationSession.getAuthenticationSession(client, token.getTabId());
      if (authenticationFlowSession != null) {
        Cookie cookie = session.getContext().getRequestHeaders().getCookies().get(AUTH_SESSION_ID);
        boolean sameBrowser = cookie != null && cookie.getValue().equals(token.getSessionId());

        // The raw key proves this request came from the emailed link; it is re-submitted by the
        // approval form so the confirm endpoint can re-verify inbox control over a POST.
        String key = session.getContext().getUri().getQueryParameters().getFirst("key");
        URI confirmUri =
            session
                .getContext()
                .getUri()
                .getBaseUriBuilder()
                .path("realms")
                .path(tokenContext.getRealm().getName())
                .path(MagicLinkContinuationStatusProviderFactory.ID)
                .path(token.getSessionId())
                .path(token.getTabId())
                .path("confirm")
                .build();

        MagicLinkContinuationBean bean =
            new MagicLinkContinuationBean(
                sameBrowser, token.getRedirectUri(), key, confirmUri.toString());

        return loginFormsProvider
            .setAttribute("magicLinkContinuation", bean)
            .createForm("email-confirmation-approve.ftl");
      }
    }

    tokenContext.getEvent().error("Expired magic link continuation session!");
    return loginFormsProvider
        .setActionUri(URI.create("#"))
        .createForm("email-confirmation-error.ftl");
  }

  @Override
  public AuthenticationSessionModel startFreshAuthenticationSession(
      MagicLinkContinuationActionToken token,
      ActionTokenContext<MagicLinkContinuationActionToken> tokenContext) {
    log.debugf("startFreshAuthenticationSession %s", token.getIssuedFor());

    ClientModel client =
        tokenContext
            .getSession()
            .clients()
            .getClientByClientId(tokenContext.getRealm(), token.getIssuedFor());
    AuthenticationSessionProvider provider = tokenContext.getSession().authenticationSessions();
    RootAuthenticationSessionModel rootAuthenticationSession =
        provider.getRootAuthenticationSession(tokenContext.getRealm(), token.getSessionId());
    if (rootAuthenticationSession == null) {
      AuthenticationSessionModel authSession =
          tokenContext.createAuthenticationSessionForClient(token.getIssuedFor());
      authSession.setAuthNote(
          org.keycloak.services.managers.AuthenticationManager.INVALIDATE_ACTION_TOKEN, "true");
      return authSession;
    }

    AuthenticationSessionModel existingAuthSession =
        rootAuthenticationSession.getAuthenticationSession(client, token.getTabId());
    if (existingAuthSession != null) {
      log.debugf("[MLC] Reusing existing auth session for tabId: %s", token.getTabId());
      return existingAuthSession;
    }

    log.debugf("[MLC] Creating new auth session for tabId: %s", token.getTabId());
    return rootAuthenticationSession.createAuthenticationSession(client);
  }
}
