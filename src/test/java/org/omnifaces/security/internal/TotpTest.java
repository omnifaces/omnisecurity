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

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.Set;

import org.junit.jupiter.api.Test;

/**
 * The codes are those of the test vectors of RFC 6238 appendix B, cut down to 6 digits, and a code is accepted in its time step, the one before and the one
 * after, once.
 */
class TotpTest {

    private static final String RFC_SECRET = Base32.encode("12345678901234567890".getBytes(US_ASCII));
    private static final Instant NOW = Instant.ofEpochSecond(1_234_567_890);

    private record Vector(long time, String code) {
    }

    @Test
    void codesMatchRfcVectors() {
        var vectors = List.of(
            new Vector(59, "287082"), new Vector(1_111_111_109L, "081804"), new Vector(1_111_111_111L, "050471"),
            new Vector(1_234_567_890L, "005924"), new Vector(2_000_000_000L, "279037"), new Vector(20_000_000_000L, "353130")
        );
        vectors.forEach(vector -> assertEquals(vector.code(), Totp.code(RFC_SECRET, Totp.timeStep(Instant.ofEpochSecond(vector.time())))));
    }

    @Test
    void codeHasAsciiDigitsInAnyDefaultLocale() {
        var defaultLocale = Locale.getDefault();
        Locale.setDefault(Locale.forLanguageTag("ar-EG"));

        try {
            assertEquals("287082", Totp.code(RFC_SECRET, 1));
        }
        finally {
            Locale.setDefault(defaultLocale);
        }
    }

    @Test
    void codeIsAcceptedOneTimeStepBeforeAndAfter() {
        var current = Totp.timeStep(NOW);

        for (var drift = -2; drift <= 2; drift++) {
            var timeStep = current + drift;
            var expected = Math.abs(drift) <= 1 ? OptionalLong.of(timeStep) : OptionalLong.empty();
            assertEquals(expected, Totp.verify(RFC_SECRET, Totp.code(RFC_SECRET, timeStep), NOW, claimed -> true), "drift " + drift);
        }
    }

    @Test
    void codeIsRefusedWhenItsTimeStepIsNotClaimed() {
        Set<Long> claimed = new HashSet<>();
        var code = Totp.code(RFC_SECRET, Totp.timeStep(NOW));
        assertEquals(OptionalLong.of(Totp.timeStep(NOW)), Totp.verify(RFC_SECRET, code, NOW, claimed::add));
        assertEquals(OptionalLong.empty(), Totp.verify(RFC_SECRET, code, NOW, claimed::add));
    }

    @Test
    void secretHas160RandomBits() {
        var secret = Totp.generateSecret();
        assertEquals(20, Base32.decode(secret).length);
        assertNotEquals(secret, Totp.generateSecret());
    }

}
