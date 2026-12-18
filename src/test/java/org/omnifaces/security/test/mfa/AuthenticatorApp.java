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
package org.omnifaces.security.test.mfa;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.util.Locale;
import java.util.regex.Pattern;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * An authenticator app with one entry, by the {@code otpauth://} URI it scans. Each code is of a later time step than the one before, starting at the current
 * one, so two codes are valid at once.
 */
public class AuthenticatorApp {

    private static final Pattern SECRET = Pattern.compile("[?&]secret=([A-Z2-7]{32})(&|$)");
    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final String ALGORITHM = "HmacSHA1";

    private final String secret;
    private long timeStep = Instant.now().getEpochSecond() / 30;

    public AuthenticatorApp(String uri) {
        var matcher = SECRET.matcher(uri);

        if (!matcher.find()) {
            throw new AssertionError("No secret in " + uri);
        }

        secret = matcher.group(1);
    }

    String secret() {
        return secret;
    }

    public String nextCode() {
        try {
            var mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(key(), ALGORITHM));
            var hash = ByteBuffer.wrap(mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(timeStep++).array()));
            return String.format(Locale.ROOT, "%06d", (hash.getInt(hash.get(hash.limit() - 1) & 15) & Integer.MAX_VALUE) % 1_000_000);
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private byte[] key() {
        var bits = new StringBuilder();
        secret.chars().forEach(character -> bits.append(Integer.toBinaryString(32 | ALPHABET.indexOf(character)).substring(1)));
        var key = new byte[bits.length() / 8];

        for (var i = 0; i < key.length; i++) {
            key[i] = (byte) Integer.parseInt(bits.substring(i * 8, i * 8 + 8), 2);
        }

        return key;
    }

}
