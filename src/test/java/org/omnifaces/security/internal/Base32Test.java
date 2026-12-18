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
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Map;

import org.junit.jupiter.api.Test;

/**
 * The encoding matches the test vectors of RFC 4648 section 10, without their padding.
 */
class Base32Test {

    private static final Map<String, String> RFC_VECTORS = Map
        .of("", "", "f", "MY", "fo", "MZXQ", "foo", "MZXW6", "foob", "MZXW6YQ", "fooba", "MZXW6YTB", "foobar", "MZXW6YTBOI");

    @Test
    void encodesAndDecodesRfcVectors() {
        RFC_VECTORS.forEach((value, encoded) -> {
            assertEquals(encoded, Base32.encode(value.getBytes(US_ASCII)));
            assertArrayEquals(value.getBytes(US_ASCII), Base32.decode(encoded));
        });
    }

    @Test
    void refusesOtherCharacters() {
        assertThrows(IllegalArgumentException.class, () -> Base32.decode("MZXW1"));
    }

}
