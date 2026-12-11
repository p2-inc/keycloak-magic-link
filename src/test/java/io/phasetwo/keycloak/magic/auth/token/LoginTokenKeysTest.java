package io.phasetwo.keycloak.magic.auth.token;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.component.ComponentModel;
import org.keycloak.crypto.KeyStatus;
import org.keycloak.crypto.KeyWrapper;
import org.keycloak.keys.KeyProvider;
import org.keycloak.models.KeyManager;
import org.keycloak.models.KeycloakContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionTaskWithResult;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

/** Which realm keys encrypt and decrypt stateless Login Tokens, and when one is created. */
class LoginTokenKeysTest {

  private final KeycloakSession session = mock(KeycloakSession.class);
  private final RealmModel realm = mock(RealmModel.class);
  private final List<ComponentModel> providers = new ArrayList<>();
  private final List<KeyWrapper> keys = new ArrayList<>();

  @BeforeEach
  void setUp() {
    when(realm.getId()).thenReturn("realm-id");
    when(realm.getName()).thenReturn("test");
    when(realm.getComponentsStream("realm-id", KeyProvider.class.getName()))
        .thenAnswer(call -> providers.stream());
    KeyManager keyManager = mock(KeyManager.class);
    when(keyManager.getKeysStream(any(), any(), any())).thenAnswer(call -> keys.stream());
    when(session.keys()).thenReturn(keyManager);
    RealmProvider realms = mock(RealmProvider.class);
    when(realms.getRealm("realm-id")).thenReturn(realm);
    when(session.realms()).thenReturn(realms);
    when(session.getContext()).thenReturn(mock(KeycloakContext.class));
  }

  private String provider(String name) {
    ComponentModel provider = new ComponentModel();
    provider.setId(UUID.randomUUID().toString());
    provider.setName(name);
    providers.add(provider);
    return provider.getId();
  }

  private KeyWrapper key(String providerId, long priority, KeyStatus status, int fill) {
    return key(providerId, priority, status, fill, 32);
  }

  private KeyWrapper key(String providerId, long priority, KeyStatus status, int fill, int size) {
    byte[] secret = new byte[size];
    java.util.Arrays.fill(secret, (byte) fill);
    KeyWrapper key = new KeyWrapper();
    key.setProviderId(providerId);
    key.setProviderPriority(priority);
    key.setStatus(status);
    key.setSecretKey(new SecretKeySpec(secret, "AES"));
    keys.add(key);
    return key;
  }

  private static int fillOf(SecretKey key) {
    return key.getEncoded()[0];
  }

  // --- Selecting keys -------------------------------------------------------------------------

  @Test
  void aRealmWithoutTheProviderHasNoKeys() {
    key(provider("some-other-provider"), 100, KeyStatus.ACTIVE, 1);

    assertTrue(LoginTokenKeys.encryptionKey(session, realm).isEmpty());
    assertTrue(LoginTokenKeys.decryptionKeys(session, realm).isEmpty());
    // The realm's other keys are never even looked at.
    verify(session, never()).keys();
  }

  @Test
  void onlyKeysOfTheLoginTokenProviderAreUsed() {
    // Keycloak's own AES key has the higher priority and must still never be picked.
    key(provider("aes-generated"), 100, KeyStatus.ACTIVE, 1);
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.ACTIVE, 2);

    assertEquals(2, fillOf(LoginTokenKeys.encryptionKey(session, realm).orElseThrow()));
    assertEquals(
        List.of(2),
        LoginTokenKeys.decryptionKeys(session, realm).stream().map(k -> fillOf(k)).toList());
  }

  @Test
  void newTokensUseTheActiveKeyWithTheHighestPriority() {
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.ACTIVE, 1);
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 30, KeyStatus.ACTIVE, 3);
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 20, KeyStatus.ACTIVE, 2);
    // Passive keys only decrypt, however high their priority.
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 90, KeyStatus.PASSIVE, 9);

    assertEquals(3, fillOf(LoginTokenKeys.encryptionKey(session, realm).orElseThrow()));
  }

  @Test
  void oldTokensCanBeOpenedWithEveryEnabledKeyNewestFirst() {
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.PASSIVE, 1);
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 30, KeyStatus.ACTIVE, 3);
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 20, KeyStatus.DISABLED, 2);

    assertEquals(
        List.of(3, 1),
        LoginTokenKeys.decryptionKeys(session, realm).stream().map(k -> fillOf(k)).toList());
  }

  @Test
  void aDisabledProviderSwitchesStatelessTokensOff() {
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.DISABLED, 1);

    assertTrue(LoginTokenKeys.encryptionKey(session, realm).isEmpty());
    assertTrue(LoginTokenKeys.decryptionKeys(session, realm).isEmpty());
  }

  @Test
  void unusableKeysAreIgnored() {
    String providerId = provider(LoginTokenKeys.KEY_PROVIDER_NAME);
    key(providerId, 50, KeyStatus.ACTIVE, 5, 20); // not an AES key length
    key(providerId, 40, null, 4); // no status
    key(providerId, 30, KeyStatus.ACTIVE, 3).setSecretKey(null);
    key(providerId, 10, KeyStatus.ACTIVE, 1, 16);

    SecretKey key = LoginTokenKeys.encryptionKey(session, realm).orElseThrow();
    assertEquals("AES", key.getAlgorithm());
    assertEquals(16, key.getEncoded().length);
    assertEquals(1, LoginTokenKeys.decryptionKeys(session, realm).size());
  }

  // --- Creating the provider on first use -----------------------------------------------------

  /** Runs "its own transaction" on the calling thread against the same mocks. */
  private MockedStatic<KeycloakModelUtils> transactions() {
    MockedStatic<KeycloakModelUtils> utils = mockStatic(KeycloakModelUtils.class);
    utils
        .when(() -> KeycloakModelUtils.runJobInTransactionWithResult(any(), any()))
        .thenAnswer(
            call ->
                call.<KeycloakSessionTaskWithResult<Optional<SecretKey>>>getArgument(1)
                    .run(session));
    return utils;
  }

  @Test
  void anExistingKeyIsReturnedWithoutCreatingAnything() {
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.ACTIVE, 1);

    try (MockedStatic<KeycloakModelUtils> utils = transactions()) {
      assertEquals(1, fillOf(LoginTokenKeys.ensureEncryptionKey(session, realm).orElseThrow()));
      utils.verifyNoInteractions();
    }
    verify(realm, never()).addComponentModel(any());
  }

  @Test
  void aDisabledProviderIsLeftAloneAndNotReplaced() {
    key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.DISABLED, 1);

    try (MockedStatic<KeycloakModelUtils> utils = transactions()) {
      assertTrue(LoginTokenKeys.ensureEncryptionKey(session, realm).isEmpty());
      utils.verifyNoInteractions();
    }
    verify(realm, never()).addComponentModel(any());
  }

  @Test
  void theProviderIsCreatedOnFirstUse() {
    when(realm.addComponentModel(any()))
        .thenAnswer(
            call -> {
              ComponentModel created = call.getArgument(0);
              providers.add(created);
              key(created.getId(), 10, KeyStatus.ACTIVE, 7);
              return created;
            });

    try (MockedStatic<KeycloakModelUtils> utils = transactions()) {
      assertEquals(7, fillOf(LoginTokenKeys.ensureEncryptionKey(session, realm).orElseThrow()));
    }

    ArgumentCaptor<ComponentModel> created = ArgumentCaptor.forClass(ComponentModel.class);
    verify(realm).addComponentModel(created.capture());
    ComponentModel provider = created.getValue();
    assertEquals(LoginTokenKeys.KEY_PROVIDER_NAME, provider.getName());
    assertEquals("aes-generated", provider.getProviderId());
    assertEquals(KeyProvider.class.getName(), provider.getProviderType());
    assertEquals("realm-id", provider.getParentId());
    // Below Keycloak's own providers (100), so Keycloak never picks this key for itself.
    assertEquals("10", provider.getConfig().getFirst("priority"));
    assertEquals("32", provider.getConfig().getFirst("secretSize"));
    assertEquals(LoginTokenKeys.autoCreatedProviderId(realm), provider.getId());
  }

  @Test
  void losingTheRaceToCreateTheProviderYieldsTheWinnersKey() {
    // The insert fails because another request was first; its provider is visible afterwards.
    when(realm.addComponentModel(any()))
        .thenAnswer(
            call -> {
              key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.ACTIVE, 4);
              throw new IllegalStateException("duplicate key");
            });

    try (MockedStatic<KeycloakModelUtils> utils = transactions()) {
      assertEquals(4, fillOf(LoginTokenKeys.ensureEncryptionKey(session, realm).orElseThrow()));
    }
  }

  @Test
  void ifNoKeyCanBeObtainedTheCallerGetsNoneInsteadOfAnError() {
    try (MockedStatic<KeycloakModelUtils> utils = mockStatic(KeycloakModelUtils.class)) {
      utils
          .when(() -> KeycloakModelUtils.runJobInTransactionWithResult(any(), any()))
          .thenThrow(new IllegalStateException("database unavailable"));

      assertTrue(LoginTokenKeys.ensureEncryptionKey(session, realm).isEmpty());
    }
  }

  @Test
  void theAutoCreatedProviderIdIsStablePerRealm() {
    String id = LoginTokenKeys.autoCreatedProviderId(realm);
    assertEquals(id, LoginTokenKeys.autoCreatedProviderId(realm));
    assertEquals(id, UUID.fromString(id).toString());

    RealmModel other = mock(RealmModel.class);
    when(other.getId()).thenReturn("other-realm-id");
    assertNotEquals(id, LoginTokenKeys.autoCreatedProviderId(other));
  }

  @Test
  void theKeyHandedOutIsAPlainAesKeyWithTheProvidersBytes() {
    KeyWrapper wrapper = key(provider(LoginTokenKeys.KEY_PROVIDER_NAME), 10, KeyStatus.ACTIVE, 6);

    assertArrayEquals(
        wrapper.getSecretKey().getEncoded(),
        LoginTokenKeys.encryptionKey(session, realm).orElseThrow().getEncoded());
  }
}
