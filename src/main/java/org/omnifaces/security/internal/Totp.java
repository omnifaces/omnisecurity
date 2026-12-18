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

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Locale;
import java.util.OptionalLong;
import java.util.function.LongPredicate;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Time-based one-time passwords by RFC 6238, with its defaults, which authenticator apps expect: HMAC-SHA-1, 6 digits, time steps of 30 seconds.
 */
final class Totp {

    private static final String ALGORITHM = "HmacSHA1";
    private static final int SECRET_BYTES = 20;
    static final int DIGITS = 6;
    static final int TIME_STEP_SECONDS = 30;
    private static final int MAX_DRIFT_TIME_STEPS = 1;
    private static final int OFFSET_MASK = 0xF;
    private static final int SIGN_MASK = 0x7FFFFFFF;
    private static final int MODULUS = (int) Math.pow(10, DIGITS);
    private static final String CODE_FORMAT = "%0" + DIGITS + "d";
    private static final SecureRandom RANDOM = new SecureRandom();

    private Totp() {
        throw new AssertionError();
    }

    /**
     * Returns a new random secret of 160 bits, as Base32: 32 characters.
     */
    static String generateSecret() {
        var secret = new byte[SECRET_BYTES];
        RANDOM.nextBytes(secret);
        return Base32.encode(secret);
    }

    /**
     * Returns the time step of the given instant.
     */
    static long timeStep(Instant instant) {
        return Math.floorDiv(instant.getEpochSecond(), TIME_STEP_SECONDS);
    }

    /**
     * Returns the code of the given Base32 secret in the given time step.
     */
    static String code(String secret, long timeStep) {
        try {
            var mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(Base32.decode(secret), ALGORITHM));
            var hash = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(timeStep).array());
            var offset = hash[hash.length - 1] & OFFSET_MASK;
            return String.format(Locale.ROOT, CODE_FORMAT, (ByteBuffer.wrap(hash).getInt(offset) & SIGN_MASK) % MODULUS);
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Returns the time step of the given code of the given Base32 secret: the one of the given instant, the one before or the one after, when the given claim
     * accepts it.
     *
     * @param secret The Base32 secret.
     * @param code The code.
     * @param now The current instant.
     * @param claim Claims a time step whose code matches, and returns whether it was not used before.
     * @return The time step of the given code, if it is valid.
     */
    static OptionalLong verify(String secret, String code, Instant now, LongPredicate claim) {
        var current = timeStep(now);

        for (var timeStep = current - MAX_DRIFT_TIME_STEPS; timeStep <= current + MAX_DRIFT_TIME_STEPS; timeStep++) {
            if (MessageDigest.isEqual(code(secret, timeStep).getBytes(US_ASCII), code.getBytes(US_ASCII)) && claim.test(timeStep)) {
                return OptionalLong.of(timeStep);
            }
        }

        return OptionalLong.empty();
    }

}
