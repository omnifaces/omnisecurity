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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.ConstraintDeclarationException;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurePassword;

/**
 * Without a request, {@link SecurePassword} checks the length in code points after NFC and the runs, each with its own message; the bounds follow NIST, and
 * each kind of run can be switched off.
 */
class SecurePasswordValidatorTest {

    private static final String TOO_SHORT = "Use at least {min} characters.";
    private static final String TOO_LONG = "Use at most {max} characters.";
    private static final String GUESSABLE = PasswordRules.GUESSABLE_MESSAGE;
    private static final String TEXT = "Mild breeze over a quiet harbor; seven gulls argue near the old lighthouse while Jorge paints boats in ochre, teal & plum. "
        + "Rain later, maybe 4pm?";

    @SecurePassword
    private String defaults;

    @SecurePassword(min = 8, max = 64, tooShortMessage = "short", tooLongMessage = "long", message = "guessable")
    private String custom;

    @SecurePassword(rejectRepeats = false, rejectSequences = false, rejectKeyboardWalks = false, rejectCommonWords = false)
    private String noRuns;

    @SecurePassword(additionalCommonWords = "OmniFaces")
    private String additional;

    @SecurePassword(min = 7)
    private String minTooLow;

    @SecurePassword(max = 63)
    private String maxTooLow;

    @SecurePassword(min = 100, max = 64)
    private String maxBelowMin;

    @SecurePassword(max = 256)
    private String highestMax;

    @SecurePassword(max = 257)
    private String maxTooHigh;

    @Test
    void nullIsValid() {
        assertTrue(validator("defaults").isValid(null, new Violations().context));
    }

    @Test
    void defaultMinIs8CodePoints() {
        assertEquals(List.of(TOO_SHORT), violations("defaults", text(7)));
        assertEquals(List.of(), violations("defaults", text(8)));
    }

    @Test
    void defaultMaxIs64CodePoints() {
        assertEquals(List.of(), violations("defaults", text(64)));
        assertEquals(List.of(TOO_LONG), violations("defaults", text(65)));
    }

    @Test
    void hugePasswordIsTooLong() {
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertEquals(List.of(TOO_LONG), violations("defaults", "a" + "\u0301\u0323".repeat(150_000))));
    }

    @Test
    void lengthCountsCodePointsAfterNfc() {
        assertEquals(List.of(), violations("defaults", "\uD83D\uDD12\uD83D\uDE80\uD83C\uDF19".repeat(4) + "\uD83D\uDD11\uD83C\uDF35\uD83E\uDD8A"));
        assertEquals(List.of(TOO_SHORT), violations("defaults", "e\u0301".repeat(7)));
    }

    @Test
    void runsAreTooEasyToGuess() {
        assertEquals(List.of(GUESSABLE), violations("defaults", "PasswordPassword"));
        assertEquals(List.of(GUESSABLE), violations("defaults", "123456789012345"));
        assertEquals(List.of(GUESSABLE), violations("defaults", "1qaz2wsx3edc4rfv"));
        assertEquals(List.of(), violations("defaults", "correct horse battery staple"));
    }

    @Test
    void commonWordsAreTooEasyToGuess() {
        assertEquals(List.of(GUESSABLE), violations("defaults", "P@ssw0rd2024!"));
        assertEquals(List.of(GUESSABLE), violations("defaults", "iloveyoudragon"));
        assertEquals(List.of(), violations("defaults", "dragonfly over the harbor"));
    }

    @Test
    void additionalCommonWordsAddToCommonWords() {
        assertEquals(List.of(GUESSABLE), violations("additional", "omnifaces2024"));
        assertEquals(List.of(GUESSABLE), violations("additional", "password"));
    }

    @Test
    void runsCanBeSwitchedOff() {
        assertEquals(List.of(), violations("noRuns", "PasswordPassword"));
        assertEquals(List.of(), violations("noRuns", "1qaz2wsx3edc4rfv"));
        assertEquals(List.of(), violations("noRuns", "P@ssw0rd2024!"));
    }

    @Test
    void customBoundsAndMessages() {
        assertEquals(List.of("short"), violations("custom", text(7)));
        assertEquals(List.of(), violations("custom", "Tq8#Wz3!"));
        assertEquals(List.of("long"), violations("custom", text(65)));
        assertEquals(List.of("guessable"), violations("custom", "abcd1234"));
    }

    @Test
    void boundsBelowNistFail() {
        assertThrows(ConstraintDeclarationException.class, () -> validator("minTooLow"));
        assertThrows(ConstraintDeclarationException.class, () -> validator("maxTooLow"));
        assertThrows(ConstraintDeclarationException.class, () -> validator("maxBelowMin"));
    }

    @Test
    void maxIsAtMost256() {
        assertDoesNotThrow(() -> validator("highestMax"));
        assertThrows(ConstraintDeclarationException.class, () -> validator("maxTooHigh"));
    }

    @Test
    void charSequenceIsAccepted() {
        assertFalse(validator("defaults").isValid(new StringBuilder("short"), new Violations().context));
    }

    @Test
    void passwordIsCheckedInRequestOfApplicationWithoutCDI() throws Exception {
        var attributes = new HashMap<String, Object>();
        var request = Stubs.stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            case "getSession", "getRequestedSessionId" -> null;
            default -> throw new UnsupportedOperationException(method);
        });
        var violations = new ArrayList<List<String>>();
        new CurrentExchange(true).doFilter(request, Stubs.stub(HttpServletResponse.class), (current, answer) -> {
            violations.add(violations("defaults", "mild breeze"));
            violations.add(violations("defaults", "password"));
        });
        assertEquals(List.of(List.of(), List.of(GUESSABLE)), violations);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String text(int length) {
        return TEXT.substring(0, length);
    }

    private static SecurePasswordValidator validator(String field) {
        var validator = new SecurePasswordValidator();
        validator.initialize(constraint(field));
        return validator;
    }

    private static List<String> violations(String field, String password) {
        var violations = new Violations();
        var valid = validator(field).isValid(password, violations.context);
        assertEquals(violations.recorded().isEmpty(), valid, password);
        return violations.recorded();
    }

    private static SecurePassword constraint(String field) {
        try {
            return SecurePasswordValidatorTest.class.getDeclaredField(field).getAnnotation(SecurePassword.class);
        }
        catch (NoSuchFieldException e) {
            throw new IllegalArgumentException(e);
        }
    }

}
