package io.phasetwo.keycloak.magic.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Which levels of authentication a Login Token records. Keycloak's LoA condition accepts only an
 * entry for exactly its own level, so the levels below the token's must be recorded with it.
 */
class LoginTokenLoaLevelsTest {

  @Test
  void recordsConfiguredLowerLevelsBeforeTheTokenLevel() {
    assertEquals(List.of(1, 2), LoginTokenHelper.levelsToRecord(2, Set.of(1, 2)));
  }

  @Test
  void tokenLevelComesLastSoItStaysTheLevelOfTheLogin() {
    assertEquals(List.of(1, 2, 3), LoginTokenHelper.levelsToRecord(3, Set.of(3, 1, 2)));
  }

  @Test
  void skipsLowerLevelsTheFlowHasNoConditionFor() {
    // Keycloak stops reading a session's levels at the first one without a condition.
    assertEquals(List.of(2), LoginTokenHelper.levelsToRecord(2, Set.of(2)));
  }

  @Test
  void doesNotRecordLevelsAboveTheToken() {
    assertEquals(List.of(1), LoginTokenHelper.levelsToRecord(1, Set.of(1, 2)));
  }

  @Test
  void recordsTheTokenLevelEvenWithoutACondition() {
    assertEquals(List.of(2), LoginTokenHelper.levelsToRecord(2, Set.of()));
    assertEquals(List.of(1, 3), LoginTokenHelper.levelsToRecord(3, Set.of(1)));
  }
}
