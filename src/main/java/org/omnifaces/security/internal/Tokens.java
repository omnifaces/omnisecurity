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
import static java.nio.charset.StandardCharsets.UTF_8;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;

import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;

/**
 * Generates tokens, and hashes them for the {@link SecurityTokenStore} of the application, which only ever sees the hashes.
 */
final class Tokens {

    private static final int TOKEN_BYTES = 32;
    private static final int CHECK_BYTES = 16;
    private static final char SEPARATOR = '.';
    private static final char MARKER = '#';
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
     * Returns a new token for a link which is mailed to the given email: a random token of {@link #generate()}, a dot, and a check of both, so that the token
     * no longer works once the email of its user changed, see {@link #isFor(String, String)}. Changing the check changes the token, whose hash then is no
     * longer stored.
     */
    static String generateFor(String email) {
        var token = generate();
        return token + SEPARATOR + check(token, email);
    }

    /**
     * Returns whether the given token of {@link #generateFor(String)} was generated for the given email, in any case.
     */
    static boolean isFor(String token, String email) {
        var separator = token.lastIndexOf(SEPARATOR);
        return separator > 0
            && MessageDigest.isEqual(check(token.substring(0, separator), email).getBytes(US_ASCII), token.substring(separator + 1).getBytes(US_ASCII));
    }

    /**
     * Returns whether the given stored token has not expired yet. {@link SecurityTokenStore#find} must skip an expired one; this holds also when the store of
     * the application does not.
     */
    static boolean isActive(SecurityToken<?> token) {
        return token.getExpires().isAfter(Instant.now());
    }

    /**
     * Returns the Base64 of the SHA-256 of the given token: 44 characters.
     */
    static String hash(String token) {
        return Base64.getEncoder().encodeToString(digest(token));
    }

    /**
     * Returns the 44 characters under which the token store keeps a row which is no token, made of the given value. They are never the {@link #hash(String)} of
     * anything, so nobody can use, change or delete the row by a token, such as a forged remember me cookie, also when the value can be guessed.
     */
    static String marker(String value) {
        return MARKER + Base64.getUrlEncoder().withoutPadding().encodeToString(digest(value));
    }

    /**
     * Returns the PKCE challenge of the given verifier by the method {@code S256}, see RFC 7636.
     */
    static String challenge(String verifier) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest(verifier));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String check(String token, String email) {
        var digest = digest(token + SEPARATOR + email.toLowerCase(Locale.ROOT));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(Arrays.copyOf(digest, CHECK_BYTES));
    }

    private static byte[] digest(String value) {
        try {
            return MessageDigest.getInstance(HASH_ALGORITHM).digest(value.getBytes(UTF_8));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

}
