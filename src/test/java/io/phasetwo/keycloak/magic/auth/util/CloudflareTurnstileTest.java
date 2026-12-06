package io.phasetwo.keycloak.magic.auth.util;

import static io.phasetwo.keycloak.magic.auth.util.CloudflareTurnstile.CF_ACTION;
import static io.phasetwo.keycloak.magic.auth.util.CloudflareTurnstile.CF_SITE_KEY;
import static io.phasetwo.keycloak.magic.auth.util.CloudflareTurnstile.CF_SITE_SECRET;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.ACTION;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.completeConfig;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.configModel;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.configWithout;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.siteverifyBody;
import static io.phasetwo.keycloak.magic.auth.util.TurnstileMocks.stubSiteverify;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

import io.phasetwo.keycloak.magic.auth.cloudflare.TurnstileResponse;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.util.JsonSerialization;

class CloudflareTurnstileTest {

  private static final String TEST_SECRET = "1x0000000000000000000000000000000AA";
  private static final String DUMMY_TOKEN = "XXXX.DUMMY.TOKEN.XXXX";
  private static final String TEST_SUCCESS =
      """
      {
        "success": true,
        "challenge_ts": "2022-02-28T15:14:30.096Z",
        "hostname": "example.com",
        "error-codes": []
      }
      """;

  @Test
  void completeConfigIsConfigured() {
    assertTrue(CloudflareTurnstile.isTurnstileCaptchaConfigured(completeConfig()));
    assertTrue(CloudflareTurnstile.getMissingConfigKeys(completeConfig()).isEmpty());
  }

  @Test
  void nullConfigIsNotConfigured() {
    assertFalse(CloudflareTurnstile.isTurnstileCaptchaConfigured(null));
    assertEquals(
        List.of(CF_SITE_KEY, CF_SITE_SECRET, CF_ACTION),
        CloudflareTurnstile.getMissingConfigKeys(null));
  }

  @ParameterizedTest
  @ValueSource(strings = {CF_SITE_KEY, CF_SITE_SECRET, CF_ACTION})
  void missingRequiredKeyIsNotConfigured(String key) {
    AuthenticatorConfigModel config = configWithout(key);

    assertFalse(CloudflareTurnstile.isTurnstileCaptchaConfigured(config));
    assertEquals(List.of(key), CloudflareTurnstile.getMissingConfigKeys(config));
  }

  @ParameterizedTest
  @ValueSource(strings = {CF_SITE_KEY, CF_SITE_SECRET, CF_ACTION})
  void blankRequiredKeyIsNotConfigured(String key) {
    AuthenticatorConfigModel config = completeConfig();
    config.getConfig().put(key, "  ");

    assertFalse(CloudflareTurnstile.isTurnstileCaptchaConfigured(config));
  }

  @ParameterizedTest
  @ValueSource(strings = {CF_SITE_KEY, CF_SITE_SECRET})
  void configWithOnlyOneCredentialIsPartiallyConfigured(String key) {
    Map<String, String> config = new HashMap<>();
    config.put(key, "value");
    config.put(CF_ACTION, ACTION);

    assertTrue(CloudflareTurnstile.isTurnstileCaptchaPartiallyConfigured(configModel(config)));
  }

  @Test
  void configWithoutCredentialsIsNotPartiallyConfigured() {
    // The admin console pre-fills the action, so an untouched config still has it set.
    Map<String, String> config = new HashMap<>();
    config.put(CF_ACTION, ACTION);

    assertFalse(CloudflareTurnstile.isTurnstileCaptchaPartiallyConfigured(configModel(config)));
    assertFalse(CloudflareTurnstile.isTurnstileCaptchaPartiallyConfigured(null));
    assertFalse(CloudflareTurnstile.isTurnstileCaptchaPartiallyConfigured(completeConfig()));
  }

  @ParameterizedTest
  @NullAndEmptySource
  @ValueSource(strings = {"  "})
  void blankTokenFailsWithoutCallingSiteverify(String token) {
    KeycloakSession session = mock(KeycloakSession.class);

    assertFalse(CloudflareTurnstile.validate(config(), token, "127.0.0.1", session));
    verifyNoInteractions(session);
  }

  @Test
  void acceptedTokenWithMatchingActionPasses() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, siteverifyBody(true, ACTION));

    assertTrue(CloudflareTurnstile.validate(config(), "token", "127.0.0.1", session));
  }

  @Test
  void rejectedTokenFails() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, siteverifyBody(false, ACTION));

    assertFalse(CloudflareTurnstile.validate(config(), "token", "127.0.0.1", session));
  }

  @Test
  void acceptedTokenWithOtherActionFails() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, siteverifyBody(true, "register"));

    assertFalse(CloudflareTurnstile.validate(config(), "token", "127.0.0.1", session));
  }

  @Test
  void acceptedTestTokenPassesWithoutAnAction() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, TEST_SUCCESS);

    assertTrue(CloudflareTurnstile.validate(testConfig(), DUMMY_TOKEN, "127.0.0.1", session));
  }

  @Test
  void testResponseWithoutActionFailsWithAProductionSecret() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, TEST_SUCCESS);

    assertFalse(CloudflareTurnstile.validate(config(), DUMMY_TOKEN, "127.0.0.1", session));
  }

  @Test
  void testResponseWithoutActionFailsWithAnotherToken() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, TEST_SUCCESS);

    assertFalse(CloudflareTurnstile.validate(testConfig(), "token", "127.0.0.1", session));
  }

  @ParameterizedTest
  @ValueSource(strings = {"{\"success\":false}", "{\"success\":true,\"action\":\"register\"}"})
  void testSecretStillRejectsFailedVerificationOrADifferentAction(String reply) throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, reply);

    assertFalse(CloudflareTurnstile.validate(testConfig(), DUMMY_TOKEN, "127.0.0.1", session));
  }

  @Test
  void siteverifyErrorStatusFails() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 500, "");

    assertFalse(CloudflareTurnstile.validate(config(), "token", "127.0.0.1", session));
  }

  @Test
  void unknownFieldsInReplyAreIgnored() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(
        session,
        200,
        "{\"success\":true,\"action\":\""
            + ACTION
            + "\",\"hostname\":\"example.com\","
            + "\"error-codes\":[],\"some_new_field\":\"x\","
            + "\"metadata\":{\"ephemeral_id\":\"abc\",\"interactive\":false,"
            + "\"ratelimited\":false,\"some_new_metadata_field\":{\"nested\":1}}}");

    assertTrue(CloudflareTurnstile.validate(config(), "token", "127.0.0.1", session));
  }

  @Test
  void rateLimitedReplyFailsClosed() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(
        session,
        200,
        "{\"success\":false,\"action\":\""
            + ACTION
            + "\","
            + "\"error-codes\":[\"internal-error\"],\"metadata\":{\"ratelimited\":true}}");

    assertFalse(CloudflareTurnstile.validate(config(), "token", "127.0.0.1", session));
  }

  @Test
  void unparseableReplyFails() throws Exception {
    KeycloakSession session = mock(KeycloakSession.class);
    stubSiteverify(session, 200, "not json");

    assertFalse(CloudflareTurnstile.validate(config(), "token", "127.0.0.1", session));
  }

  @Test
  void ratelimitedMetadataIsParsed() throws Exception {
    TurnstileResponse response =
        JsonSerialization.readValue(
            "{\"success\":false,\"metadata\":{\"ratelimited\":true,\"other\":1}}",
            TurnstileResponse.class);

    assertEquals(Boolean.TRUE, response.getMetadata().getRatelimited());
  }

  private static CloudflareTurnstile.Config config() {
    return CloudflareTurnstile.readConfig(completeConfig().getConfig());
  }

  private static CloudflareTurnstile.Config testConfig() {
    Map<String, String> config = completeConfig().getConfig();
    config.put(CF_SITE_SECRET, TEST_SECRET);
    return CloudflareTurnstile.readConfig(config);
  }
}
