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
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

import org.omnifaces.security.SecurityConfig;

/**
 * Encrypts the secrets of {@link Totp} for the user store, by AES-GCM with the {@link SecurityConfig#totpSecretKey()}. The stored text is a version, and the
 * random IV with the encrypted secret as Base64.
 */
final class TotpSecrets {

    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int MIN_BYTES = IV_BYTES + TAG_BITS / Byte.SIZE;
    private static final String VERSION = "v1.";
    private static final String UNREADABLE = "The stored TOTP secret cannot be decrypted. Is it stored unchanged, and is @SecurityConfig(totpSecretKey) still"
        + " the key it was stored with?";
    private static final SecureRandom RANDOM = new SecureRandom();

    private TotpSecrets() {
        throw new AssertionError();
    }

    /**
     * Returns the given secret, encrypted with the given key. Each call gives another text.
     */
    static String encrypt(SecretKey key, String secret) {
        var iv = new byte[IV_BYTES];
        RANDOM.nextBytes(iv);

        try {
            var encrypted = crypt(Cipher.ENCRYPT_MODE, key, iv, secret.getBytes(US_ASCII));
            return VERSION + Base64.getEncoder().encodeToString(ByteBuffer.allocate(iv.length + encrypted.length).put(iv).put(encrypted).array());
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Returns the secret which {@link #encrypt} encrypted with the given key.
     *
     * @throws IllegalStateException When the given text was changed, or encrypted with another key.
     */
    static String decrypt(SecretKey key, String stored) {
        if (!stored.startsWith(VERSION)) {
            throw new IllegalStateException(UNREADABLE);
        }

        try {
            var bytes = Base64.getDecoder().decode(stored.substring(VERSION.length()));

            if (bytes.length < MIN_BYTES) {
                throw new IllegalStateException(UNREADABLE);
            }

            var encrypted = Arrays.copyOfRange(bytes, IV_BYTES, bytes.length);
            return new String(crypt(Cipher.DECRYPT_MODE, key, Arrays.copyOf(bytes, IV_BYTES), encrypted), US_ASCII);
        }
        catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException(UNREADABLE, e);
        }
    }

    private static byte[] crypt(int mode, SecretKey key, byte[] iv, byte[] value) throws GeneralSecurityException {
        var cipher = Cipher.getInstance(ALGORITHM);
        cipher.init(mode, key, new GCMParameterSpec(TAG_BITS, iv));
        return cipher.doFinal(value);
    }

}
