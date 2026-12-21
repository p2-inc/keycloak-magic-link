package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.AUTH_SESSION_ID;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_CONFIRMED;

import io.phasetwo.keycloak.magic.MagicLink;
import io.phasetwo.keycloak.magic.auth.model.MagicLinkContinuationBean;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Cookie;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.time.Instant;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.events.EventBuilder;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;

/**
 * Provides REST endpoints for the magic link continuation flow: a public status poll, and the
 * confirm endpoint the emailed approval page POSTs to.
 *
 * <p>Confirmation is a POST that carries the action-token key (proof of inbox control). It is
 * deliberately NOT performed on the bare GET of the emailed link: a GET is issued by mail scanners,
 * link-preview bots and unwitting clicks, and confirming on GET would let whoever initiated the login
 * (the attacker) be logged in as the inbox owner. The GET only renders an approval page; this POST,
 * driven by a human form submission, is what confirms.
 */
@JBossLog
@Path("")
public class MagicLinkContinuationStatusProvider implements RealmResourceProvider {
  public static final String AUTH_NOTE_STATE = "MLC_STATE";
  public static final String AUTH_NOTE_MINTED_EMAIL = "MLC_MINTED_EMAIL";

  /**
   * {@code "false"} when the authenticator that sent the link has "Reset credentials on first email
   * verification" turned off. Absent (a session started by an older version) means reset.
   */
  public static final String AUTH_NOTE_RESET_CREDENTIALS = "MLC_RESET_CREDENTIALS";

  public static final String STATE_PENDING = "pending";
  public static final String STATE_CONFIRMED = "confirmed";
  public static final String STATE_EXPIRED = "expired";

  private final KeycloakSession session;

  public MagicLinkContinuationStatusProvider(KeycloakSession session) {
    this.session = session;
  }

  @Override
  public Object getResource() {
    // Return this provider directly - no authentication required
    // Security is provided by the authentication session cookie
    return this;
  }

  @Override
  public void close() {}

  @GET
  @Path("{sessionId}/{tabId}/status")
  @Produces(MediaType.APPLICATION_JSON)
  public Response status(
      @PathParam("sessionId") String sessionId, @PathParam("tabId") String tabId) {
    log.debugf("[MLC] Polling status for sessionId: %s, tabId: %s", sessionId, tabId);

    // This endpoint must be accessible during the authentication flow
    // We use sessionId from URL because the magic link is clicked from a different device
    RealmModel realm = session.getContext().getRealm();
    AuthenticationSessionModel authSession = findAuthSessionByIds(realm, sessionId, tabId);

    if (authSession == null) {
      log.debugf(
          "[MLC] Auth session not found (likely consumed), returning 404 for tabId: %s", tabId);
      return Response.status(Response.Status.NOT_FOUND)
          .entity(Map.of("error", "Session not found or already consumed"))
          .build();
    }

    String note = authSession.getAuthNote(AUTH_NOTE_STATE);
    String sessionConfirmed = authSession.getAuthNote(SESSION_CONFIRMED);
    String state = (note == null) ? STATE_PENDING : note;

    long now = Instant.now().getEpochSecond();
    String expStr = authSession.getClientNote("auth_session_exp");
    long exp = (expStr != null) ? parseLongSafe(expStr, now) : now;
    long expiresIn = Math.max(0, exp - now);

    log.debugf(
        "[MLC] Auth session found - tabId: %s, MLC_STATE: %s, SESSION_CONFIRMED: %s, state: %s, expiresIn: %d",
        tabId, note, sessionConfirmed, state, expiresIn);

    Map<String, Object> response = Map.of("state", state, "expires_in", expiresIn);
    log.debugf("[MLC] Returning response: %s", response);
    return Response.ok(response).build();
  }

  /**
   * Confirms the waiting authentication session. Driven by the approval page's form POST, which
   * carries the action-token {@code key} that proves control of the mailbox the link was sent to.
   */
  @POST
  @Path("{sessionId}/{tabId}/confirm")
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  @Produces(MediaType.TEXT_HTML)
  public Response confirm(
      @PathParam("sessionId") String sessionId,
      @PathParam("tabId") String tabId,
      @FormParam("key") String key) {
    RealmModel realm = session.getContext().getRealm();
    LoginFormsProvider forms = session.getProvider(LoginFormsProvider.class);

    MagicLinkContinuationActionToken token = null;
    try {
      token = session.tokens().decode(key, MagicLinkContinuationActionToken.class);
    } catch (Exception e) {
      log.warnf("[MLC] confirm: token decode failed: %s", e.getMessage());
    }

    // The token must verify (signature + expiry) and must be bound to exactly this waiting session.
    if (token == null
        || !sessionId.equals(token.getSessionId())
        || !tabId.equals(token.getTabId())) {
      log.warnf(
          "[MLC] confirm: missing or mismatched token for sessionId=%s tabId=%s", sessionId, tabId);
      return forms.setActionUri(URI.create("#")).createForm("email-confirmation-error.ftl");
    }

    ClientModel client = session.clients().getClientByClientId(realm, token.getIssuedFor());
    RootAuthenticationSessionModel root =
        session.authenticationSessions().getRootAuthenticationSession(realm, sessionId);
    AuthenticationSessionModel authFlow =
        (root == null || client == null) ? null : root.getAuthenticationSession(client, tabId);
    if (authFlow == null) {
      return forms.setActionUri(URI.create("#")).createForm("email-confirmation-error.ftl");
    }

    UserModel user = authFlow.getAuthenticatedUser();
    if (user != null) {
      // Confer "verified" only when the account still has the address the link was minted for, so a
      // link minted before an email change cannot verify a new, unproven address. The minted-for
      // address is recorded as an auth note when the link is sent; absent (legacy) means verify.
      String mintedForEmail = authFlow.getAuthNote(AUTH_NOTE_MINTED_EMAIL);
      boolean emailStillMatches =
          mintedForEmail == null
              || (user.getEmail() != null && mintedForEmail.equalsIgnoreCase(user.getEmail()));
      if (emailStillMatches) {
        MagicLink.confirmEmailOwnership(
            session,
            realm,
            user,
            new EventBuilder(realm, session, session.getContext().getConnection()).client(client),
            authFlow,
            !"false".equalsIgnoreCase(authFlow.getAuthNote(AUTH_NOTE_RESET_CREDENTIALS)));
      } else {
        log.warnf(
            "[MLC] confirm: link for user %s was minted for a different email than the account now"
                + " has; not marking the current email verified.",
            user.getId());
      }
    }
    authFlow.setAuthNote(SESSION_CONFIRMED, "true");
    authFlow.setAuthNote(AUTH_NOTE_STATE, STATE_CONFIRMED);
    log.debugf("[MLC] Session confirmed via POST for tabId: %s", tabId);

    Cookie cookie = session.getContext().getRequestHeaders().getCookies().get(AUTH_SESSION_ID);
    boolean sameBrowser = cookie != null && cookie.getValue().equals(sessionId);
    MagicLinkContinuationBean bean =
        new MagicLinkContinuationBean(sameBrowser, token.getRedirectUri());
    return forms
        .setAuthenticationSession(authFlow)
        .setActionUri(URI.create("#"))
        .setAttribute("magicLinkContinuation", bean)
        .createForm("email-confirmation.ftl");
  }

  private AuthenticationSessionModel findAuthSessionByIds(
      RealmModel realm, String sessionId, String tabId) {
    // Find the auth session by sessionId (not by cookie, since magic link can be clicked from
    // different device)
    RootAuthenticationSessionModel root =
        session.authenticationSessions().getRootAuthenticationSession(realm, sessionId);
    if (root == null) {
      log.warnf("[MLC] No root authentication session found for sessionId: %s", sessionId);
      return null;
    }

    log.debugf(
        "[MLC] Found root session, searching for tabId %s in %d auth sessions",
        tabId, root.getAuthenticationSessions().size());

    for (String key : root.getAuthenticationSessions().keySet()) {
      AuthenticationSessionModel s = root.getAuthenticationSessions().get(key);
      log.debugf("[MLC] Checking auth session with tabId: %s", s.getTabId());
      if (tabId.equals(s.getTabId())) {
        log.debugf("[MLC] Found matching auth session for tabId: %s", tabId);
        return s;
      }
    }
    log.warnf("[MLC] No auth session found with tabId: %s in sessionId: %s", tabId, sessionId);
    return null;
  }

  private long parseLongSafe(String s, long fallback) {
    try {
      return Long.parseLong(s);
    } catch (Exception e) {
      return fallback;
    }
  }
}
