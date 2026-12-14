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

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;

import org.omnifaces.security.SecurityTokenStore;

/**
 * Generates tokens, and hashes them for the {@link SecurityTokenStore} of the application, which only ever sees the hashes.
 */
final class Tokens {

    private static final int TOKEN_BYTES = 32;
    private static final String HASH_ALGORITHM = "SHA-256";
    private static final SecureRandom RANDOM = new SecureRandom();

    private Tokens() {
        throw new AssertionError();
    }

    /**
     * Returns a new random token of 32 bytes, as URL-safe Base64 without padding, so it fits in a cookie and in a link as it is.
     */
    static String generate() {
        var bytes = new byte[TOKEN_BYTES];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Returns the Base64 of the SHA-256 of the given token: 44 characters.
     */
    static String hash(String token) {
        try {
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance(HASH_ALGORITHM).digest(token.getBytes(US_ASCII)));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

}
