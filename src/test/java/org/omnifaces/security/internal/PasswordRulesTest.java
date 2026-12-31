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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.text.Normalizer;
import java.text.Normalizer.Form;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.omnifaces.security.SecurePassword;
import org.omnifaces.security.internal.PasswordRules.Run;

/**
 * Length counts Unicode code points after NFC; the runs and the words cover the entire password without regard to case.
 */
class PasswordRulesTest {

    private static final Set<Run> ALL = EnumSet.allOf(Run.class);

    @SecurePassword
    private String defaults;

    @SecurePassword(rejectCommonWords = false, additionalCommonWords = "OmniFaces")
    private String additional;

    @Test
    void normalizeComposes() {
        assertEquals("caf\u00e9", PasswordRules.normalize("cafe\u0301"));
    }

    @Test
    void longestSecurePasswordIsNotTooLongWhenTypedDecomposed() {
        var composed = "\u1F82".repeat(PasswordRules.HIGHEST_MAX_LENGTH);
        var decomposed = Normalizer.normalize(composed, Form.NFD);
        assertEquals(PasswordRules.MAX_CHARS, decomposed.length());
        assertEquals(composed, PasswordRules.normalize(decomposed));
    }

    @Test
    void foldingDoesNotMakeLongestPasswordLonger() {
        var password = "\uFB03".repeat(PasswordRules.HIGHEST_MAX_LENGTH);
        assertEquals(PasswordRules.HIGHEST_MAX_LENGTH, PasswordRules.length(PasswordRules.fold(password)));
        assertEquals(PasswordRules.MAX_CHARS, PasswordRules.length(PasswordRules.fold("\u0390".repeat(PasswordRules.MAX_CHARS))));
        assertTrue(PasswordRules.isMadeOf(password, Set.of(Run.REPEAT), List.of()));
    }

    @Test
    void lengthCountsCodePoints() {
        assertEquals(2, PasswordRules.length("\uD83D\uDD12\uD83D\uDD11"));
        assertEquals(4, PasswordRules.length(PasswordRules.normalize("cafe\u0301")));
    }

    @Test
    void repeatsAreFound() {
        assertTrue(PasswordRules.isMadeOf("aaaaaaaa", ALL, List.of()));
        assertTrue(PasswordRules.isMadeOf("abcabcabc", Set.of(Run.REPEAT), List.of()));
        assertTrue(PasswordRules.isMadeOf("PasswordPassword", Set.of(Run.REPEAT), List.of()));
        assertTrue(PasswordRules.isMadeOf("aaaa1111", Set.of(Run.REPEAT), List.of()));
        assertFalse(PasswordRules.isMadeOf("passwordpasswor", Set.of(Run.REPEAT), List.of()));
    }

    @Test
    void sequencesAreFoundBothWays() {
        assertTrue(PasswordRules.isMadeOf("123456789", Set.of(Run.SEQUENCE), List.of()));
        assertTrue(PasswordRules.isMadeOf("ABCDEFGH", Set.of(Run.SEQUENCE), List.of()));
        assertTrue(PasswordRules.isMadeOf("zyxwvuts", Set.of(Run.SEQUENCE), List.of()));
        assertTrue(PasswordRules.isMadeOf("abcdef987654", Set.of(Run.SEQUENCE), List.of()));
        assertFalse(PasswordRules.isMadeOf("abcdcbad", Set.of(Run.SEQUENCE), List.of()));
        assertFalse(PasswordRules.isMadeOf("acegikmo", Set.of(Run.SEQUENCE), List.of()));
    }

    @Test
    void keyboardWalksAreFoundAcrossRowsAndShift() {
        assertTrue(PasswordRules.isMadeOf("qwertyuiop", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("1q2w3e4r5t", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("1qaz2wsx3edc", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("!@#$%^&*", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("ASDFGHJKL", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertFalse(PasswordRules.isMadeOf("qazwsxedc", Set.of(Run.SEQUENCE), List.of()));
        assertFalse(PasswordRules.isMadeOf("qpalzm", Set.of(Run.KEYBOARD_WALK), List.of()));
    }

    @Test
    void keyboardWalksAreFoundOnOtherLayouts() {
        assertTrue(PasswordRules.isMadeOf("azertyuiop", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("&\u00e9\"'(\u00a7\u00e8!", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("&\u00e9\"'(-\u00e8_", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("qwertzuiop\u00fc", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("<yxcvbnm", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("\u0439\u0446\u0443\u043a\u0435\u043d", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("\u0444\u0456\u0432\u0430", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("789456123", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("147258369", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("159753", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertFalse(PasswordRules.isMadeOf("qwertzazerty", Set.of(Run.REPEAT), List.of()));
        assertFalse(PasswordRules.isMadeOf("19281928", Set.of(Run.KEYBOARD_WALK), List.of()));
    }

    @Test
    void runsOfDifferentKindsCombine() {
        assertTrue(PasswordRules.isMadeOf("qwerty123456", ALL, List.of()));
        assertTrue(PasswordRules.isMadeOf("aaaaqwerty1234", ALL, List.of()));
        assertTrue(PasswordRules.isMadeOf("qwertyabcdef", ALL, List.of()));
        assertFalse(PasswordRules.isMadeOf("qwertyabcdef", Set.of(Run.KEYBOARD_WALK), List.of()));
    }

    @Test
    void onlyEntirePasswordCounts() {
        assertFalse(PasswordRules.isMadeOf("qwerty123456 horse", ALL, List.of()));
        assertFalse(PasswordRules.isMadeOf("correct horse battery staple", ALL, List.of()));
        assertFalse(PasswordRules.isMadeOf("Tq8#Wz3!", ALL, List.of()));
        assertFalse(PasswordRules.isMadeOf("aaaaaaaa", Set.of(), List.of()));
        assertFalse(PasswordRules.isMadeOf("", ALL, List.of()));
    }

    @Test
    void runsAreFoundAfterFoldingAndInOtherScripts() {
        assertTrue(PasswordRules.isMadeOf("\u0430\u0431\u0432\u0433\u0434\u0435", Set.of(Run.SEQUENCE), List.of()));
        assertTrue(PasswordRules.isMadeOf("STRASSE-stra\u00dfe-", Set.of(Run.REPEAT), List.of()));
    }

    @Test
    void wordsAreFoundWithoutRegardToCase() {
        var words = List.of("Alice@Example.com", "alice");
        assertTrue(PasswordRules.isMadeOf("alice@example.COM", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("ALICE", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("alicealice", Set.of(), words));
        assertFalse(PasswordRules.isMadeOf("alice in wonderland", Set.of(), words));
        assertFalse(PasswordRules.isMadeOf("alice", Set.of(), List.of()));
    }

    @Test
    void wordsAreFoundWithLookAlikes() {
        var words = List.of("password", "trustno1");
        assertTrue(PasswordRules.isMadeOf("passw0rd", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("p4ssword", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("P@$$W0RD", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("trustnol", Set.of(), words));
        assertFalse(PasswordRules.isMadeOf("passw0rk", Set.of(), words));
    }

    @Test
    void wordsAreFoundWithDigitsForLetters() {
        var words = List.of("baseball", "geheim", "zomer", "dragon");
        assertTrue(PasswordRules.isMadeOf("8aseball", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("9eheim", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("6eheim", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("2omer", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("dra6on", Set.of(), words));
        assertFalse(PasswordRules.isMadeOf("6aseball", Set.of(), words));
    }

    @Test
    void affixOfAtMostFiveNonLettersIsAllowedAroundWords() {
        var words = List.of("password", "welcome", "dragon");
        assertTrue(PasswordRules.isMadeOf("password!", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("dragon1987!", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("!welcome2026", Set.of(), words));
        assertTrue(PasswordRules.isMadeOf("2024qwertydragon!", ALL, words));
        assertFalse(PasswordRules.isMadeOf("dragon19870!", Set.of(), words));
        assertFalse(PasswordRules.isMadeOf("!!!welcome!!!", Set.of(), words));
        assertFalse(PasswordRules.isMadeOf("passwordmanager", Set.of(), words));
    }

    @Test
    void affixOfAtMostFiveNonLettersIsAllowedAroundSequencesAndKeyboardWalks() {
        assertTrue(PasswordRules.isMadeOf("12345678910", Set.of(Run.SEQUENCE), List.of()));
        assertTrue(PasswordRules.isMadeOf("1234567891", Set.of(Run.SEQUENCE), List.of()));
        assertTrue(PasswordRules.isMadeOf("qwerty12", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("!qwerty2026", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertTrue(PasswordRules.isMadeOf("aaaaqwerty12", ALL, List.of()));
        assertFalse(PasswordRules.isMadeOf("qwerty192837", Set.of(Run.KEYBOARD_WALK), List.of()));
        assertFalse(PasswordRules.isMadeOf("!!!abcdef!!!", Set.of(Run.SEQUENCE), List.of()));
        assertFalse(PasswordRules.isMadeOf("123456789a", ALL, List.of()));
        assertFalse(PasswordRules.isMadeOf("zebrazebra19!", ALL, List.of()));
        assertFalse(PasswordRules.isMadeOf("qwerty12", Set.of(Run.SEQUENCE), List.of()));
    }

    @Test
    void wordsAndRunsCombine() {
        var words = List.of("password", "dragon");
        assertTrue(PasswordRules.isMadeOf("password123456", ALL, words));
        assertTrue(PasswordRules.isMadeOf("dragonqwerty", ALL, words));
        assertTrue(PasswordRules.isMadeOf("dragonpassword", Set.of(), words));
        assertFalse(PasswordRules.isMadeOf("dragonfly2026", ALL, words));
    }

    @Test
    void commonWordsFollowTheConstraint() throws NoSuchFieldException {
        var defaults = PasswordRules.commonWordsOf(constraint("defaults"));
        assertTrue(PasswordRules.isMadeOf("Welcome2024!", Set.of(), defaults));
        assertTrue(PasswordRules.isMadeOf("wachtw00rd", Set.of(), defaults));
        assertTrue(PasswordRules.isMadeOf("Contrase\u00f1a123", Set.of(), defaults));
        assertTrue(PasswordRules.isMadeOf("s3nha2024", Set.of(), defaults));
        assertTrue(PasswordRules.isMadeOf("tiamo!!", Set.of(), defaults));
        assertTrue(PasswordRules.isMadeOf("\u041f\u0430\u0440\u043e\u043b\u044c", Set.of(), defaults));
        assertFalse(PasswordRules.isMadeOf("omnifaces", Set.of(), defaults));

        var additional = PasswordRules.commonWordsOf(constraint("additional"));
        assertTrue(PasswordRules.isMadeOf("0mnifaces!", Set.of(), additional));
        assertFalse(PasswordRules.isMadeOf("password", Set.of(), additional));
    }

    @ParameterizedTest
    @ValueSource(
        strings = {
            "woaini520", "woaini5201314", "sakura123", "Saranghae1!", "tkfkdgo123", "\uBE44\uBC00\uBC88\uD6381234", "sayangku", "mahalkita", "matkhau123",
            "namaste1",
            "habibi123", "shalom2024", "merhaba1", "haslo123", "heslo1234", "losenord1", "salasana", "jelszo123", "lozinka1", "october2024!"
        }
    )
    void commonWordsOfManyLanguagesAreFound(String password) throws NoSuchFieldException {
        assertTrue(PasswordRules.isMadeOf(password, Set.of(Run.SEQUENCE), PasswordRules.commonWordsOf(constraint("defaults"))));
    }

    @Test
    void wordsAreFoundWithoutRegardToAccents() {
        assertTrue(PasswordRules.isMadeOf("contrasena", Set.of(), List.of("contrase\u00f1a")));
        assertTrue(PasswordRules.isMadeOf("caf\u00e9", Set.of(), List.of("cafe")));
        assertTrue(PasswordRules.isMadeOf("matkhau", Set.of(), List.of("m\u1eadtkh\u1ea9u")));
        assertTrue(PasswordRules.isMadeOf("haslo", Set.of(), List.of("has\u0142o")));
        assertTrue(PasswordRules.isMadeOf("kobenhavn", Set.of(), List.of("k\u00f8benhavn")));
        assertTrue(PasswordRules.isMadeOf("dep", Set.of(), List.of("\u0111\u1eb9p")));
        assertTrue(PasswordRules.isMadeOf("\u0130STANBUL", Set.of(), List.of("istanbul")));
        assertTrue(PasswordRules.isMadeOf("a\u015fk\u0131m", Set.of(), List.of("askim")));
        assertTrue(PasswordRules.isMadeOf("\u03b9\u0390", Set.of(), List.of("\u03b9\u03b9")));
        assertTrue(PasswordRules.isMadeOf("\u03b9\u03b9", Set.of(), List.of("\u03b9\u0390")));
    }

    @Test
    void marksWhichMakeAnotherLetterAreNoAccents() {
        assertFalse(PasswordRules.isMadeOf("\uac01", Set.of(), List.of("\uac04")));
        assertFalse(PasswordRules.isMadeOf("\u30ac\u30b9", Set.of(), List.of("\u30ab\u30b9")));
        assertFalse(PasswordRules.isMadeOf("\u0c2e\u0c48", Set.of(), List.of("\u0c2e\u0c46")));
    }

    @Test
    void eachCommonWordIsListedOnce() throws NoSuchFieldException {
        var words = PasswordRules.commonWordsOf(constraint("defaults"));

        for (var word : words) {
            var same = words.stream().filter(other -> PasswordRules.length(other) == PasswordRules.length(word))
                .filter(other -> PasswordRules.isMadeOf(word, Set.of(), List.of(other))).toList();
            assertEquals(List.of(word), same);
        }
    }

    @Test
    void isMadeOfFoldsCaseBeyondLowerCase() {
        assertTrue(PasswordRules.isMadeOf("STRASSE-STRASSE", Set.of(), List.of("stra\u00dfe-stra\u00dfe")));
    }

    @Test
    void wordsAreNormalized() {
        assertTrue(PasswordRules.isMadeOf("caf\u00e9", Set.of(), List.of("CAFE\u0301")));
    }

    @Test
    void wordsOfEmailAddLocalPart() {
        assertEquals(List.of("alice@example.com", "alice"), PasswordRules.wordsOf("alice@example.com"));
        assertEquals(List.of("Alice Example"), PasswordRules.wordsOf("Alice Example"));
        assertEquals(List.of("@alice"), PasswordRules.wordsOf("@alice"));
        assertEquals(List.of("a@b@example.com", "a@b"), PasswordRules.wordsOf("a@b@example.com"));
    }

    @Test
    void wordsOfURLAreHostAndLabelsButLast() {
        assertEquals(List.of("shop.example.com", "shop", "example"), PasswordRules.wordsOfURL("https://shop.example.com/app"));
        assertEquals(List.of("localhost"), PasswordRules.wordsOfURL("http://localhost:8080"));
    }

    @Test
    void wordsOfURLDropTrailingDotAndDecodePunycode() {
        assertEquals(List.of("example.com", "example"), PasswordRules.wordsOfURL("https://example.com./app"));
        assertEquals(List.of("b\u00fccher.example", "b\u00fccher"), PasswordRules.wordsOfURL("https://xn--bcher-kva.example/"));
    }

    @Test
    void urlWithoutHostHasNoWords() {
        assertEquals(List.of(), PasswordRules.wordsOfURL("/app"));
    }

    @Test
    void wordsOfURLOfIPAddressAreOnlyTheAddress() {
        assertEquals(List.of("192.168.1.10"), PasswordRules.wordsOfURL("http://192.168.1.10:8080/app"));
        assertEquals(List.of("[::1]"), PasswordRules.wordsOfURL("http://[::1]:8080/app"));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static SecurePassword constraint(String field) throws NoSuchFieldException {
        return PasswordRulesTest.class.getDeclaredField(field).getAnnotation(SecurePassword.class);
    }

}
