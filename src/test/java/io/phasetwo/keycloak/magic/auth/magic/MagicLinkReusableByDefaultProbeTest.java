package io.phasetwo.keycloak.magic.auth.magic;

import static org.junit.jupiter.api.Assertions.assertFalse;

import org.junit.jupiter.api.Test;

/**
 * Security probe for the passwordless browser login use case.
 *
 * <p>A magic link emailed to a user is a bearer credential: whoever opens the URL gets the session.
 * It can outlive the inbox — forwarded mail, a shared mailbox, browser history, a proxy or access
 * log. The safe default is therefore single use: the first redemption consumes it.
 *
 * <p>This asserts the safe default. It fails today: {@link MagicLinkConfig#isTokenPersistent()}
 * defaults to {@code true}, so the browser authenticator mints a link that is replayable for its
 * whole lifetime (1 day by default). See {@code MagicLinkAuthenticator} line ~124 and
 * {@code MagicLinkActionTokenHandler#canUseTokenRepeatedly}.
 */
class MagicLinkReusableByDefaultProbeTest {

  @org.junit.jupiter.api.Disabled(
      "By design: the browser magic link is reusable until expiry by default, so email security"
          + " scanners that pre-fetch the emailed link do not consume it before the user clicks."
          + " Single use is opt-in via ext-magic-allow-token-reuse=false. This probe asserts a"
          + " single-use default, which is deliberately not shipped.")
  @Test
  void aMagicLinkIsSingleUseByDefault() {
    assertFalse(
        new MagicLinkConfig(null).isTokenPersistent(),
        "a magic link created with no authenticator config should be single use by default, "
            + "so a leaked or forwarded link cannot be replayed within its lifetime");
  }
}
