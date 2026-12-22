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

import jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash;

import org.junit.jupiter.api.Test;

/**
 * A hash with fewer iterations than now, or in another format, is outdated.
 */
class Pbkdf2PasswordHasherTest {

    private static final int ITERATIONS = 1000;

    private final Pbkdf2PasswordHasher hasher = new Pbkdf2PasswordHasher(Stubs.stub(Pbkdf2PasswordHash.class, (method, args) -> null), ITERATIONS);

    @Test
    void hashWithFewerIterationsIsOutdated() {
        assertNeedsRehash(true, hashWith(ITERATIONS - 1));
        assertNeedsRehash(false, hashWith(ITERATIONS));
        assertNeedsRehash(false, hashWith(ITERATIONS + 1));
    }

    @Test
    void hashOfOtherFormatIsOutdated() {
        assertNeedsRehash(true, "$2a$10$abcdefghijklmnopqrstuv");
        assertNeedsRehash(true, "PBKDF2WithHmacSHA256:many:salt:hash");
    }

    private void assertNeedsRehash(boolean expected, String hash) {
        assertEquals(expected, hasher.needsRehash(hash), hash);
    }

    private static String hashWith(int iterations) {
        return "PBKDF2WithHmacSHA256:" + iterations + ":salt:hash";
    }

}
