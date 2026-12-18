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

import java.io.ByteArrayOutputStream;

/**
 * Base32 by RFC 4648, without padding, as authenticator apps expect it.
 */
final class Base32 {

    private static final String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final int CHARACTER_BITS = 5;
    private static final int CHARACTER_MASK = (1 << CHARACTER_BITS) - 1;
    private static final int BYTE_MASK = 0xFF;
    private static final String INVALID = "The value is not Base32.";

    private Base32() {
        throw new AssertionError();
    }

    /**
     * Returns the Base32 of the given bytes.
     */
    static String encode(byte[] bytes) {
        var encoded = new StringBuilder();
        var buffer = 0;
        var bits = 0;

        for (var value : bytes) {
            buffer = buffer << Byte.SIZE | value & BYTE_MASK;
            bits += Byte.SIZE;

            while (bits >= CHARACTER_BITS) {
                bits -= CHARACTER_BITS;
                encoded.append(ALPHABET.charAt(buffer >> bits & CHARACTER_MASK));
            }
        }

        if (bits > 0) {
            encoded.append(ALPHABET.charAt(buffer << CHARACTER_BITS - bits & CHARACTER_MASK));
        }

        return encoded.toString();
    }

    /**
     * Returns the bytes of the given Base32.
     *
     * @throws IllegalArgumentException When the given value is not Base32 in upper case without padding. The message does not hold the value.
     */
    static byte[] decode(String encoded) {
        var bytes = new ByteArrayOutputStream();
        var buffer = 0;
        var bits = 0;

        for (var i = 0; i < encoded.length(); i++) {
            var value = ALPHABET.indexOf(encoded.charAt(i));

            if (value < 0) {
                throw new IllegalArgumentException(INVALID);
            }

            buffer = buffer << CHARACTER_BITS | value;
            bits += CHARACTER_BITS;

            if (bits >= Byte.SIZE) {
                bits -= Byte.SIZE;
                bytes.write(buffer >> bits);
            }
        }

        return bytes.toByteArray();
    }

}
