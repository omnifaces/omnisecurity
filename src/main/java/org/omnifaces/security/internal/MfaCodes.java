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

import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;
import java.util.stream.Stream;

/**
 * The codes a user types as second step of a login: a {@link Totp} code of 6 digits, or a recovery code of 24 Base32 characters. A recovery code has 120 random
 * bits, so a plain SHA-256 of it can be stored: NIST SP 800-63B-4 section 3.1.2.2 asks a salted password hash only below 112 bits.
 */
final class MfaCodes {

    private static final int RECOVERY_CODES = 10;
    private static final int RECOVERY_CODE_BYTES = 15;
    private static final Pattern GROUP = Pattern.compile("(.{4})(?!$)");
    private static final String GROUP_REPLACEMENT = "$1-";
    private static final Pattern SEPARATORS = Pattern.compile("[\\s\\p{Z}\\p{Pd}\\p{Cf}\u2212]+");
    private static final Pattern TOTP = Pattern.compile("[0-9]{" + Totp.DIGITS + "}");
    private static final SecureRandom RANDOM = new SecureRandom();

    private MfaCodes() {
        throw new AssertionError();
    }

    /**
     * Returns ten new random recovery codes, each in groups of four characters with dashes between them.
     */
    static List<String> generateRecoveryCodes() {
        return Stream.generate(MfaCodes::generateRecoveryCode).limit(RECOVERY_CODES).toList();
    }

    /**
     * Returns the given code as typed by the user without whitespace and dashes, in upper case.
     */
    static String normalize(String code) {
        return SEPARATORS.matcher(code).replaceAll("").toUpperCase(Locale.ROOT);
    }

    /**
     * Returns whether the given normalized code has the form of a {@link Totp} code.
     */
    static boolean isTotp(String normalizedCode) {
        return TOTP.matcher(normalizedCode).matches();
    }

    private static String generateRecoveryCode() {
        var bytes = new byte[RECOVERY_CODE_BYTES];
        RANDOM.nextBytes(bytes);
        return GROUP.matcher(Base32.encode(bytes)).replaceAll(GROUP_REPLACEMENT);
    }

}
