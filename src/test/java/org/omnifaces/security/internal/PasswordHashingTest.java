/*
 * Copyright OmniFaces
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on
 * an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations under the License.
 */
package org.omnifaces.security.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

import java.sql.SQLException;
import java.time.Duration;
import java.util.List;
import java.util.function.Consumer;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityLegacyPasswordHasher;
import org.omnifaces.security.SecurityPasswordHasher;
import org.omnifaces.security.internal.PasswordHashing.Verification;

/**
 * Every verification costs at least one verification at the current strength, and no hash makes it fail with an exception: so neither the response time nor the
 * status tells whether an account exists.
 */
class PasswordHashingTest {

    private static final String PASSWORD = "secret";
    private static final String CURRENT = "current:";
    private static final String OUTDATED = "outdated:";
    private static final String LEGACY = "legacy:";
    private static final String OTHER_LEGACY = "otherlegacy:";
    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final String HUGE = "a" + "\u0301\u0323".repeat(150_000);

    private int verifications;
    private PasswordHashing hashing;

    private final class CountingHasher implements SecurityPasswordHasher {

        @Override
        public String hash(String password) {
            return CURRENT + password;
        }

        @Override
        public boolean verify(String password, String hash) {
            verifications++;

            if (hash.startsWith(CURRENT) || hash.startsWith(OUTDATED)) {
                return hash.endsWith(":" + password);
            }

            if (hash.isEmpty()) {
                throw new IllegalArgumentException("Empty hash.");
            }

            throw sneaky(new SQLException("A checked exception which an interceptor rethrows without declaring it."));
        }

        @Override
        public boolean needsRehash(String hash) {
            return hash.startsWith(OUTDATED);
        }

    }

    private record LegacyHasher(String prefix) implements SecurityLegacyPasswordHasher {

        @Override
        public boolean supports(String hash) {
            return hash.startsWith(prefix);
        }

        @Override
        public boolean verify(String password, String hash) {
            if (hash.equals(prefix)) {
                throw new IllegalArgumentException("No hash after the prefix.");
            }

            return hash.equals(prefix + password);
        }

    }

    @BeforeEach
    void init() {
        hashing = new PasswordHashing();
        hashing.init(new CountingHasher(), List.of(new LegacyHasher(LEGACY), new LegacyHasher(OTHER_LEGACY)));
        verifications = 0;
    }

    private void assertVerification(Verification expected, String hash, int expectedVerifications) {
        assertEquals(expected, hashing.verify(PASSWORD, hash), String.valueOf(hash));
        assertEquals(expectedVerifications, verifications, String.valueOf(hash));
    }

    @Test
    void currentHash() {
        assertVerification(Verification.MATCH, CURRENT + PASSWORD, 1);
    }

    @Test
    void currentHashMismatch() {
        assertVerification(Verification.MISMATCH, CURRENT + "other", 1);
    }

    @Test
    void outdatedHashIsFollowedByDummy() {
        assertVerification(Verification.MATCH_OUTDATED, OUTDATED + PASSWORD, 2);
    }

    @Test
    void outdatedHashMismatchIsFollowedByDummy() {
        assertVerification(Verification.MISMATCH, OUTDATED + "other", 2);
    }

    @Test
    void legacyHashIsVerifiedByItsOwnHasherAndOutdated() {
        assertVerification(Verification.MATCH_OUTDATED, LEGACY + PASSWORD, 1);
        verifications = 0;
        assertVerification(Verification.MATCH_OUTDATED, OTHER_LEGACY + PASSWORD, 1);
    }

    @Test
    void legacyHashMismatchIsFollowedByDummy() {
        assertVerification(Verification.MISMATCH, LEGACY + "other", 1);
    }

    @Test
    void unreadableLegacyHashIsFollowedByDummy() {
        assertVerification(Verification.MISMATCH, LEGACY, 1);
    }

    @Test
    void exceptionOfSupportsIsMismatchFollowedByDummy() {
        hashing.init(new CountingHasher(), List.of(new LegacyHasher(null)));
        assertVerification(Verification.MISMATCH, CURRENT + PASSWORD, 1);
    }

    @Test
    void missingHashIsReplacedByDummy() {
        assertVerification(Verification.MISMATCH, null, 1);
    }

    @Test
    void unreadableHashIsFollowedByDummy() {
        Consumer<String> check = hash -> {
            verifications = 0;
            assertVerification(Verification.MISMATCH, hash, 2);
        };
        check.accept("");
        check.accept("garbage");
    }

    @Test
    void passwordIsNormalizedToNfcBeforeHashingAndVerifying() {
        var composed = "caf\u00e9";
        var decomposed = "cafe\u0301";
        assertEquals(CURRENT + composed, hashing.hash(decomposed));
        assertEquals(Verification.MATCH, hashing.verify(decomposed, CURRENT + composed));
    }

    @Test
    void tooLongPasswordMatchesNothingAtTheCostOfOneVerification() {
        assertTimeoutPreemptively(TIMEOUT, () -> {
            for (var hash : new String[] { CURRENT + HUGE, OUTDATED + HUGE, null }) {
                verifications = 0;
                assertEquals(Verification.MISMATCH, hashing.verify(HUGE, hash));
                assertEquals(1, verifications);
            }
        });
    }

    @Test
    void tooLongPasswordIsNotHashed() {
        assertTimeoutPreemptively(TIMEOUT, () -> assertThrows(IllegalArgumentException.class, () -> hashing.hash(HUGE)));
    }

    @Test
    void longestAllowedPasswordMatches() {
        var longest = "x".repeat(PasswordRules.MAX_CHARS);
        assertEquals(Verification.MATCH, hashing.verify(longest, hashing.hash(longest)));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    @SuppressWarnings("unchecked")
    private static <E extends Exception> RuntimeException sneaky(Exception exception) throws E {
        throw (E) exception;
    }

}
