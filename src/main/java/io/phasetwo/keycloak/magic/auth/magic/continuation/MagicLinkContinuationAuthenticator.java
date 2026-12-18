package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.MAGIC_LINK;
import static io.phasetwo.keycloak.magic.auth.util.Authenticators.is;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.AUTH_SESSION_EXP;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_STATE;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_CONFIRMED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_EXPIRATION;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_INITIATED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_EXPIRED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_PENDING;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.TIMEOUT;
import static org.keycloak.services.validation.Validation.FIELD_USERNAME;

import io.phasetwo.keycloak.magic.MagicLink;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.UriBuilder;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.ZonedDateTime;
import java.util.Map;
import java.util.function.Supplier;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.managers.AuthenticationSessionManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.utils.StringUtil;

@JBossLog
public class MagicLinkContinuationAuthenticator extends UsernamePasswordForm {

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    log.debug("MagicLinkContinuationAuthenticator.authenticate");

    if (sessionExpired(context)) {
      AuthenticationSessionManager manager = new AuthenticationSessionManager(context.getSession());
      manager.removeTabIdInAuthenticationSession(
          context.getRealm(), context.getAuthenticationSession());

      context.getEvent().error(Errors.SESSION_EXPIRED);
      Response challengeResponse =
          challenge(context, Messages.EXPIRED_ACTION_TOKEN_NO_SESSION, FIELD_USERNAME);
      context.failureChallenge(
          AuthenticationFlowError.GENERIC_AUTHENTICATION_ERROR, challengeResponse);
      return;
    }

    String attemptedUsername = MagicLink.getAttemptedUsername(context);
    String sessionConfirmed = context.getAuthenticationSession().getAuthNote(SESSION_CONFIRMED);
    if (StringUtil.isNotBlank(sessionConfirmed)) {
      UserModel user;
      if (MagicLink.isValidEmail(attemptedUsername)) {
        user = context.getSession().users().getUserByEmail(context.getRealm(), attemptedUsername);
      } else {
        user =
            context.getSession().users().getUserByUsername(context.getRealm(), attemptedUsername);
      }
      context.setUser(user);
      context.getAuthenticationSession().setAuthenticatedUser(user);
      context.success();
    } else if (attemptedUsername == null) {
      super.authenticate(context);
    } else if (MagicLink.isPassive(context)) {
      log.debugf("Passive request, not sending a magic link to %s", attemptedUsername);
      super.authenticate(context);
    } else {
      String sessionInitiated = context.getAuthenticationSession().getAuthNote(SESSION_INITIATED);
      if (StringUtil.isBlank(sessionInitiated)) {
        log.debugf(
            "Found attempted username %s from previous authenticator, skipping login form",
            attemptedUsername);
        action(context);
      } else {
        // Pass tabId, sessionId and polling URL to template for JavaScript polling
        String tabId = context.getAuthenticationSession().getTabId();
        String sessionId = context.getAuthenticationSession().getParentSession().getId();
        String baseUri = context.getUriInfo().getBaseUri().toString();
        if (!baseUri.endsWith("/")) {
          baseUri += "/";
        }
        String pollingUrl =
            baseUri
                + "realms/"
                + context.getRealm().getName()
                + "/magic-link-continuation/"
                + sessionId
                + "/"
                + tabId
                + "/status";
        context.challenge(
            context
                .form()
                .setAttribute("tabId", tabId)
                .setAttribute("pollingUrl", pollingUrl)
                .createForm("view-email-continuation.ftl"));
      }
    }
  }

  private boolean sessionExpired(AuthenticationFlowContext context) {
    String expiration = context.getAuthenticationSession().getAuthNote(SESSION_EXPIRATION);
    if (StringUtil.isNotBlank(expiration)) {
      ZonedDateTime expirationTime = ZonedDateTime.parse(expiration);
      boolean expired = expirationTime.isBefore(ZonedDateTime.now());
      if (expired) {
        // Set MLC_STATE to expired when session expires
        context.getAuthenticationSession().setAuthNote(MLC_STATE, STATE_EXPIRED);
      }
      return expired;
    }
    return false;
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    log.debug("MagicLinkAuthenticator.action");

    // If session is already confirmed, complete the authentication
    String sessionConfirmed = context.getAuthenticationSession().getAuthNote(SESSION_CONFIRMED);
    if (StringUtil.isNotBlank(sessionConfirmed)) {
      log.debugf("[MLC] Session already confirmed in action(), completing authentication");
      String attemptedUsername = MagicLink.getAttemptedUsername(context);
      UserModel user;
      if (MagicLink.isValidEmail(attemptedUsername)) {
        user = context.getSession().users().getUserByEmail(context.getRealm(), attemptedUsername);
      } else {
        user =
            context.getSession().users().getUserByUsername(context.getRealm(), attemptedUsername);
      }
      context.setUser(user);
      context.getAuthenticationSession().setAuthenticatedUser(user);
      context.success();
      return;
    }

    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();

    String email = MagicLink.trimToNull(formData.getFirst(AuthenticationManager.FORM_USERNAME));
    // check for empty email
    if (email == null) {
      // - first check for email from previous authenticator
      email = MagicLink.getAttemptedUsername(context);
    }
    log.debugf("email in action is %s", email);
    // - throw error if still empty
    if (email == null) {
      context.getEvent().error(Errors.USER_NOT_FOUND);
      Response challengeResponse =
          challenge(context, getDefaultChallengeMessage(context), FIELD_USERNAME);
      context.failureChallenge(AuthenticationFlowError.INVALID_USER, challengeResponse);
      return;
    }

    String clientId = context.getSession().getContext().getClient().getClientId();

    // Clone rather than context.newEvent(): newEvent() replaces the flow's LOGIN-typed event with
    // an untyped one, and enabledUser() then fails with "Attempted to define event error without
    // first setting the event type" (Keycloak 26.8+).
    EventBuilder event = context.getEvent().clone();

    UserModel user =
        MagicLink.getOrCreate(
            context.getSession(),
            context.getRealm(),
            email,
            // create users only for valid email addresses, not for any input in the form
            isForceCreate(context, false) && MagicLink.isValidEmail(email),
            false,
            false,
            MagicLink.registerEvent(event, MAGIC_LINK));

    // check for no/invalid email address
    if (user == null
        || MagicLink.trimToNull(user.getEmail()) == null
        || !MagicLink.isValidEmail(user.getEmail())) {
      context
          .getEvent()
          .detail(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, email)
          .event(EventType.LOGIN_ERROR)
          .error(Errors.INVALID_EMAIL);
      context
          .getAuthenticationSession()
          .setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, email);
      log.debugf("user attempted to login with username/email: %s", email);
      // Unknown users get the same pending session and UI, but no token or email.
      challengePending(context, email);
      return;
    }

    log.debugf("user is %s %s", user.getEmail(), user.isEnabled());

    // check for enabled user
    if (!enabledUser(context, user)) {
      return; // the enabledUser method sets the challenge
    }

    int timeout = getTimeout(context, 10);

    int validityInSecs = 60 * timeout;
    // Record the address the link is minted for, so confirmation can refuse to verify a different
    // email the account may be changed to before the link is approved.
    context
        .getAuthenticationSession()
        .setAuthNote(MagicLinkContinuationStatusProvider.AUTH_NOTE_MINTED_EMAIL, user.getEmail());
    MagicLinkContinuationActionToken token =
        MagicLink.createExpandedActionToken(
            user, clientId, validityInSecs, context.getAuthenticationSession());
    String externalMagicLinkUrl = null;

    if (context.getAuthenticatorConfig() != null) {
      externalMagicLinkUrl =
          context
              .getAuthenticatorConfig()
              .getConfig()
              .get(MagicLinkContinuationAuthenticatorFactory.EXTERNAL_MAGIC_LINK_URL);
    }

    String link =
        buildMagicLink(
            externalMagicLinkUrl,
            () -> token.serialize(context.getSession(), context.getRealm(), context.getUriInfo()),
            () -> MagicLink.linkFromActionToken(context.getSession(), context.getRealm(), token));
    boolean sent = MagicLink.sendMagicLinkContinuationEmail(context.getSession(), user, link);
    log.debugf("sent email to %s? %b", user.getEmail(), sent);

    challengePending(context, email);
  }

  static String buildMagicLink(
      String externalMagicLinkUrl,
      Supplier<String> serializedTokenSupplier,
      Supplier<String> standardLinkSupplier) {

    // Preserve existing behavior when no external URL is configured.
    if (externalMagicLinkUrl == null || externalMagicLinkUrl.isBlank()) {
      return standardLinkSupplier.get();
    }

    URI uri;

    try {
      uri = new URI(externalMagicLinkUrl.trim());
    } catch (URISyntaxException e) {
      log.warn("Invalid external magic link URL configuration; using standard Keycloak URL");
      return standardLinkSupplier.get();
    }

    // Require an absolute HTTPS URL with a valid host.
    // Reject userinfo and fragments to avoid unexpected token exposure.
    if (!"https".equalsIgnoreCase(uri.getScheme())
        || uri.getHost() == null
        || uri.getHost().isBlank()
        || uri.getRawUserInfo() != null
        || uri.getRawFragment() != null) {

      log.warn(
          "External magic link URL must be an absolute HTTPS URL "
              + "without userinfo or fragment; using standard Keycloak URL");

      return standardLinkSupplier.get();
    }

    return UriBuilder.fromUri(uri)
        .queryParam("key", serializedTokenSupplier.get())
        .build()
        .toString();
  }

  private void challengePending(AuthenticationFlowContext context, String email) {
    int timeout = getTimeout(context, 10);
    context
        .getAuthenticationSession()
        .setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, email);
    context.getAuthenticationSession().setAuthNote(SESSION_INITIATED, "true");

    String sessionExpiration =
        ZonedDateTime.now()
            .plusMinutes(timeout)
            .plusSeconds(2) // clock skew
            .toString();
    context.getAuthenticationSession().setAuthNote(SESSION_EXPIRATION, sessionExpiration);

    // Set MLC_STATE to pending and auth_session_exp for polling endpoint
    context.getAuthenticationSession().setAuthNote(MLC_STATE, STATE_PENDING);
    long exp = (System.currentTimeMillis() / 1000L) + (timeout * 60);
    context.getAuthenticationSession().setClientNote(AUTH_SESSION_EXP, String.valueOf(exp));

    // Pass tabId, sessionId and polling URL to template for JavaScript polling
    String tabId = context.getAuthenticationSession().getTabId();
    String sessionId = context.getAuthenticationSession().getParentSession().getId();
    String baseUri = context.getUriInfo().getBaseUri().toString();
    if (!baseUri.endsWith("/")) {
      baseUri += "/";
    }
    String pollingUrl =
        baseUri
            + "realms/"
            + context.getRealm().getName()
            + "/magic-link-continuation/"
            + sessionId
            + "/"
            + tabId
            + "/status";
    context.challenge(
        context
            .form()
            .setAttribute("tabId", tabId)
            .setAttribute("pollingUrl", pollingUrl)
            .createForm("view-email-continuation.ftl"));
  }

  private boolean isForceCreate(AuthenticationFlowContext context, boolean defaultValue) {
    return is(context, CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, defaultValue);
  }

  @Override
  protected boolean validateForm(
      AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
    log.debug("validateForm");
    return validateUser(context, formData);
  }

  @Override
  protected Response challenge(
      AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
    log.debug("challenge");
    LoginFormsProvider forms = context.form();
    if (!formData.isEmpty()) forms.setFormData(formData);
    return forms.createLoginUsername();
  }

  @Override
  protected Response createLoginForm(LoginFormsProvider form) {
    log.debug("createLoginForm");
    return form.createLoginUsername();
  }

  @Override
  protected String getDefaultChallengeMessage(AuthenticationFlowContext context) {
    log.debug("getDefaultChallengeMessage");
    return context.getRealm().isLoginWithEmailAllowed()
        ? Messages.INVALID_USERNAME_OR_EMAIL
        : Messages.INVALID_USERNAME;
  }

  private int getTimeout(AuthenticationFlowContext context, int defaultValue) {
    AuthenticatorConfigModel authenticatorConfig = context.getAuthenticatorConfig();
    if (authenticatorConfig == null) return defaultValue;

    Map<String, String> config = authenticatorConfig.getConfig();
    if (config == null) return defaultValue;
    try {
      return Integer.parseInt(config.get(TIMEOUT));
    } catch (NumberFormatException e) {
      return defaultValue;
    }
  }
}
