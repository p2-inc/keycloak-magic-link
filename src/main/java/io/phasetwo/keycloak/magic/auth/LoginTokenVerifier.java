package io.phasetwo.keycloak.magic.auth;

import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.CONFIRM_LOGIN_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.NOTE_PENDING_LOGIN_CONFIRMATION;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.NOTE_PENDING_TOKEN;
import static io.phasetwo.keycloak.magic.auth.LoginTokenHelper.clearLoginHint;

import io.phasetwo.keycloak.magic.auth.token.StatelessLoginToken;
import java.util.function.Consumer;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;

/**
 * Authenticator that completes Login Token authentication inside the Keycloak browser flow via
 * {@code login_hint}.
 *
 * <h2>Flow</h2>
 *
 * <ol>
 *   <li>Backend calls {@code POST /realms/{realm}/login-token} to obtain a UUID credential
 *       reference stored in {@link org.keycloak.models.SingleUseObjectProvider} (Infinispan).
 *   <li>The app opens an OIDC auth URL with {@code login_hint=lt:{uuid}}.
 *   <li>This authenticator reads {@code login_hint}, looks up the credential by UUID, validates
 *       expiry and client. If an existing session for a <em>different</em> user is found, a
 *       confirmation form is shown (or the session is expired silently if {@code
 *       confirmUserSwitch=false} and <b>Always confirm user switch</b> is off). With <b>Confirm
 *       before login</b> on, a "continue as ..." page is shown first. Otherwise the authenticator
 *       enforces the use limit, sets the user and optional LOA, and calls {@code
 *       context.success()}.
 *   <li>Subsequent authenticators (e.g. TOTP for LOA=2) run in the same browser session.
 * </ol>
 *
 * <h2>Placement</h2>
 *
 * Add as <strong>ALTERNATIVE</strong> <em>before Cookie</em> in the browser flow so that
 * {@code login_hint} is evaluated before the Cookie authenticator can short-circuit the flow with a
 * different user's existing session.
 *
 * <p>All shared logic lives in {@link LoginTokenHelper}. For manual token entry via a UI form see
 * {@link LoginTokenFormAuthenticator}.
 */
@JBossLog
public class LoginTokenVerifier implements Authenticator {

  /**
   * Public delegates kept for backward compatibility — {@code LoginTokenResource} and any other
   * code outside the {@code auth} package references these constants.
   */
  public static final String RESUME_PREFIX = LoginTokenHelper.RESUME_PREFIX;

  public static final String DATA_KEY_PREFIX = LoginTokenHelper.DATA_KEY_PREFIX;

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    String loginHint =
        context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);

    if (loginHint == null || !loginHint.startsWith(RESUME_PREFIX)) {
      context.attempted();
      return;
    }

    String tokenId = loginHint.substring(RESUME_PREFIX.length());
    verify(context, tokenId, LoginTokenHelper.isEnabled(context, CONFIRM_LOGIN_CONFIG_PROPERTY));
  }

  /**
   * @param confirmLogin whether the "continue as ..." page is still due; {@code false} once the
   *     user has answered it
   */
  private void verify(AuthenticationFlowContext context, String tokenId, boolean confirmLogin) {
    Consumer<String> autoLogout =
        tid -> {
          String hint =
              context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
          log.debugf("[LT] auto-logout for token '%s'", StatelessLoginToken.logId(tid));
          LoginTokenHelper.redirectAfterLogout(context, tid, hint);
        };
    // Without an auto-logout handler the helper always asks before switching users.
    boolean alwaysConfirmSwitch =
        LoginTokenHelper.isEnabled(context, ALWAYS_CONFIRM_USER_SWITCH_CONFIG_PROPERTY);

    LoginTokenHelper.handleTokenId(
        context,
        tokenId,
        () -> {
          clearLoginHint(context);
          context.setForwardedInfoMessage("loginTokenInvalid");
          context.attempted();
        },
        alwaysConfirmSwitch ? null : autoLogout,
        confirmLogin);
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    String pendingConfirmation =
        context.getAuthenticationSession().getAuthNote(NOTE_PENDING_LOGIN_CONFIRMATION);
    if (pendingConfirmation != null) {
      // The token is verified again from scratch: it may have expired or been used up while the
      // page was open, and somebody else may have signed in on this browser in the meantime.
      LoginTokenHelper.handleLoginConfirmationAction(
          context, pendingConfirmation, tid -> verify(context, tid, false));
      return;
    }

    String pendingToken = context.getAuthenticationSession().getAuthNote(NOTE_PENDING_TOKEN);
    if (pendingToken == null) {
      context.attempted();
      return;
    }

    LoginTokenHelper.handleUserSwitchAction(
        context,
        pendingToken,
        tid -> {
          String hint =
              context.getAuthenticationSession().getClientNote(OIDCLoginProtocol.LOGIN_HINT_PARAM);
          log.debugf(
              "[LT] user-switch confirmed, expiring cookies and redirecting for token '%s'",
              StatelessLoginToken.logId(tid));
          LoginTokenHelper.redirectAfterLogout(context, tid, hint);
        });
  }

  // -------------------------------------------------------------------------

  @Override
  public boolean requiresUser() {
    return false;
  }

  @Override
  public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
    return true;
  }

  @Override
  public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {}

  @Override
  public void close() {}
}
