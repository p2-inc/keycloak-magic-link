package io.phasetwo.keycloak.magic.resources;

import static io.phasetwo.keycloak.magic.resources.LoginTokenResource.expirationError;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import org.junit.jupiter.api.Test;

/** Bounds of {@code expiration_seconds}; the upper one is the server option. */
class LoginTokenExpirationLimitTest {

  private static final long NO_LIMIT = 0;

  @Test
  void aLifetimeMustBePositive() {
    assertEquals("expiration_seconds must be positive", expirationError(0, NO_LIMIT));
    assertEquals("expiration_seconds must be positive", expirationError(-1, 3600));
  }

  @Test
  void withoutALimitAnyPositiveLifetimeIsAccepted() {
    assertNull(expirationError(1, NO_LIMIT));
    assertNull(expirationError(Integer.MAX_VALUE, NO_LIMIT));
  }

  @Test
  void theLimitItselfIsAccepted() {
    assertNull(expirationError(3600, 3600));
    assertNull(expirationError(300, 3600));
  }

  @Test
  void aLifetimeAboveTheLimitIsRejectedAndTheLimitIsNamed() {
    assertEquals("expiration_seconds must not exceed 3600", expirationError(3601, 3600));
  }
}
