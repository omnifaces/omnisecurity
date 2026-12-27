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

import java.net.IDN;
import java.net.URI;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

import org.omnifaces.security.SecurePassword;

/**
 * The rules of {@link SecurePassword}, designed based on section 3.1.1.2 of NIST SP 800-63B rev 4: length in Unicode code points after NFC normalization, and
 * the entire password checked, without regard to case, for runs such as repeats, sequences and keyboard walks, and for words, such as common words and the
 * email of the user.
 */
public final class PasswordRules {

    /** The lowest {@link SecurePassword#min()}: NIST requires at least 8 characters, also when the password is only part of multi-factor authentication. */
    public static final int LOWEST_MIN_LENGTH = 8;

    /** The lowest {@link SecurePassword#max()}: NIST advises to permit at least 64 characters. */
    public static final int LOWEST_MAX_LENGTH = 64;

    /** The highest {@link SecurePassword#max()}: the time to look for runs and words grows with the cube of the length. */
    public static final int HIGHEST_MAX_LENGTH = 256;

    /** The most {@code char}s which NFC normalization composes to one code point, e.g. for U+1F82. */
    private static final int MAX_CHARS_PER_CODE_POINT = 4;

    /**
     * The most {@code char}s of a password: the time to normalize a longer one can grow with the square of its length. A password within
     * {@link #HIGHEST_MAX_LENGTH} always fits, however it is typed.
     */
    public static final int MAX_CHARS = HIGHEST_MAX_LENGTH * MAX_CHARS_PER_CODE_POINT;

    /** The default message for a password which is made of runs and words. */
    public static final String GUESSABLE_MESSAGE = "This password is too easy to guess.";

    private static final String MISSING = "The new password must not be null or empty.";
    private static final String TOO_LONG = "The password must not be longer than " + MAX_CHARS + " chars.";
    private static final int MAX_AFFIX_LENGTH = 5;
    private static final int MIN_REPEATS = 2;
    private static final int MIN_RUN_LENGTH = 3;
    private static final int KEY_WIDTH = 4;
    private static final int[] ANSI_ROW_OFFSETS = { 0, 6, 7, 9 };
    private static final int[] ISO_ROW_OFFSETS = { 0, 6, 7, 5 };
    private static final int[] GRID_ROW_OFFSETS = { 0, 0, 0, 0 };
    private static final int STAGGERED_REACH = KEY_WIDTH - 1;
    private static final int GRID_REACH = KEY_WIDTH;
    private static final List<Keyboard> KEYBOARDS = List.of(
        new Keyboard(
            ANSI_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "`1234567890-=", "qwertyuiop[]\\", "asdfghjkl;'", "zxcvbnm,./" },
            new String[] { "~!@#$%^&*()_+", "QWERTYUIOP{}|", "ASDFGHJKL:\"", "ZXCVBNM<>?" }
        ),
        new Keyboard(
            ISO_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "²&é\"'(-è_çà)=", "azertyuiop^$", "qsdfghjklmù*", "<wxcvbn,;:!" },
            new String[] { "²1234567890°+", "AZERTYUIOP¨£", "QSDFGHJKLM%µ", ">WXCVBN?./§" }
        ),
        new Keyboard(
            ISO_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "²&é\"'(§è!çà)-", "azertyuiop^$", "qsdfghjklmùµ", "<wxcvbn,;:=" },
            new String[] { "³1234567890°_", "AZERTYUIOP¨*", "QSDFGHJKLM%£", ">WXCVBN?./+" }
        ),
        new Keyboard(
            ISO_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "^1234567890ß´", "qwertzuiopü+", "asdfghjklöä#", "<yxcvbnm,.-" },
            new String[] { "°!\"§$%&/()=?`", "QWERTZUIOPÜ*", "ASDFGHJKLÖÄ'", ">YXCVBNM;:_" }
        ),
        new Keyboard(
            ISO_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "§1234567890'^", "qwertzuiopü¨", "asdfghjklöä$", "<yxcvbnm,.-" },
            new String[] { "°+\"*ç%&/()=?`", "QWERTZUIOPè!", "ASDFGHJKLéà£", ">YXCVBNM;:_" }
        ),
        new Keyboard(
            ANSI_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "ё1234567890-=", "йцукенгшщзхъ\\", "фывапролджэ", "ячсмитьбю." },
            new String[] { "Ё!\"№;%:?*()_+", "ЙЦУКЕНГШЩЗХЪ/", "ФЫВАПРОЛДЖЭ", "ЯЧСМИТЬБЮ," }
        ),
        new Keyboard(
            ANSI_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "'1234567890-=", "йцукенгшщзхї\\", "фівапролджє", "ячсмитьбю." },
            new String[] { "₴!\"№;%:?*()_+", "ЙЦУКЕНГШЩЗХЇ/", "ФІВАПРОЛДЖЄ", "ЯЧСМИТЬБЮ," }
        ),
        new Keyboard(
            ANSI_ROW_OFFSETS, STAGGERED_REACH,
            new String[] { "ё1234567890-=", "йцукенгшўзх'\\", "фывапролджэ", "ячсмітьбю." },
            new String[] { "Ё!\"№;%:?*()_+", "ЙЦУКЕНГШЎЗХ'/", "ФЫВАПРОЛДЖЭ", "ЯЧСМІТЬБЮ," }
        ),
        new Keyboard(
            GRID_ROW_OFFSETS, GRID_REACH,
            new String[] { "789", "456", "123", "0" },
            new String[] { "789", "456", "123", "0" }
        )
    );
    private static final Set<String> COMMON_WORDS = Set.of(
        // English
        "password", "passwd", "passcode", "pass", "letmein", "welcome", "login", "admin", "administrator", "root", "user", "guest", "test", "secret",
        "changeme", "default", "iloveyou", "love", "monkey", "dragon", "master", "sunshine", "princess", "football", "baseball", "soccer", "shadow", "superman",
        "batman", "trustno1", "whatever", "hello", "freedom", "computer", "starwars", "pokemon", "access", "flower", "summer", "winter", "spring", "autumn",

        // French
        "motdepasse", "bonjour", "soleil", "jetaime", "bienvenue", "amour", "chocolat", "hiver", "printemps",

        // German
        "passwort", "kennwort", "hallo", "schatz", "geheim", "willkommen", "ichliebedich", "fussball", "sommer",

        // Dutch
        "wachtwoord", "welkom", "voetbal", "liefde", "schatje", "zomer",

        // Spanish
        "contraseña", "clave", "hola", "teamo", "tequiero", "amor", "bienvenido", "secreto", "futbol", "verano",

        // Portuguese
        "senha", "bemvindo", "segredo", "futebol", "saudade",

        // Italian
        "ciao", "amore", "tiamo", "benvenuto", "segreto", "calcio",

        // Russian
        "пароль", "привет", "любовь",

        // Russian, typed on the US layout
        "gfhjkm", "ghbdtn",

        // Ukrainian
        "привіт", "кохання",

        // Belarusian
        "прывітанне", "каханне"
    );
    private static final String EMAIL_AT = "@";
    private static final String HOST_LABEL_SEPARATOR = "\\.";
    private static final Pattern TRAILING_DOT = Pattern.compile("\\.$");
    private static final Pattern IP_ADDRESS = Pattern.compile("\\[.*\\]|[0-9.]+");

    private PasswordRules() {
        throw new AssertionError();
    }

    /**
     * Returns whether the given password, not normalized, has more than {@link #MAX_CHARS}.
     *
     * @param password The password.
     * @return Whether the given password is too long to normalize.
     */
    public static boolean isTooLong(CharSequence password) {
        return password.length() > MAX_CHARS;
    }

    /**
     * Refuses the given password when it is too long.
     *
     * @param password The password.
     * @throws IllegalArgumentException When the given password {@link #isTooLong(CharSequence)}.
     */
    public static void requireNotTooLong(CharSequence password) {
        if (isTooLong(password)) {
            throw new IllegalArgumentException(TOO_LONG);
        }
    }

    /**
     * Refuses the given new password when it is {@code null}, empty or too long.
     *
     * @param password The new password.
     * @throws IllegalArgumentException When the given new password is {@code null}, empty, or {@link #isTooLong(CharSequence)}.
     */
    public static void requireNew(CharSequence password) {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException(MISSING);
        }

        requireNotTooLong(password);
    }

    /**
     * Returns the given password normalized to NFC, as NIST advises before hashing, so that the same characters typed on another device give the same hash.
     *
     * @param password The password.
     * @return The given password normalized to NFC.
     * @throws IllegalArgumentException When the given password {@link #isTooLong(CharSequence)}.
     */
    public static String normalize(String password) {
        requireNotTooLong(password);
        return Normalizer.normalize(password, Normalizer.Form.NFC);
    }

    /**
     * Returns the length of the given normalized password, in Unicode code points.
     *
     * @param normalized The password, as returned by {@link #normalize(String)}.
     * @return The length of the given password, in Unicode code points.
     */
    public static int length(String normalized) {
        return normalized.codePointCount(0, normalized.length());
    }

    /**
     * A kind of run of characters.
     */
    public enum Run {

        /** A part repeated at least twice, e.g. {@code aaaa}, {@code abcabc} or {@code passwordpassword}. */
        REPEAT,

        /** At least 3 characters, each one code point above or each one below the one before, e.g. {@code 12345} or {@code zyxw}. */
        SEQUENCE,

        /**
         * At least 3 characters, each on a key next to the one before, shift ignored, on one of the keyboards QWERTY, French or Belgian AZERTY, German or Swiss
         * QWERTZ, Russian, Ukrainian or Belarusian ЙЦУКЕН, or the numeric keypad, e.g. {@code qwerty}, {@code 1q2w}, {@code !@#$}, {@code azerty},
         * {@code йцукен} or {@code 789456}.
         */
        KEYBOARD_WALK;

    }

    /**
     * Returns whether the length of the given password lies within the bounds of the given constraint.
     *
     * @param normalized The password, see {@link #normalize(String)}.
     * @param constraint The constraint.
     * @return Whether the length of the given password lies within the bounds of the given constraint.
     */
    static boolean isAllowedLength(String normalized, SecurePassword constraint) {
        var length = length(normalized);
        return length >= constraint.min() && length <= constraint.max();
    }

    /**
     * Returns the kinds of runs which the given constraint refuses.
     *
     * @param constraint The constraint.
     * @return The kinds of runs which the given constraint refuses.
     */
    public static Set<Run> runsOf(SecurePassword constraint) {
        var runs = EnumSet.noneOf(Run.class);

        if (constraint.rejectRepeats()) {
            runs.add(Run.REPEAT);
        }

        if (constraint.rejectSequences()) {
            runs.add(Run.SEQUENCE);
        }

        if (constraint.rejectKeyboardWalks()) {
            runs.add(Run.KEYBOARD_WALK);
        }

        return runs;
    }

    /**
     * Returns the common words which the given constraint refuses: the built-in ones when {@link SecurePassword#rejectCommonWords()}, and the
     * {@link SecurePassword#additionalCommonWords()}.
     *
     * @param constraint The constraint.
     * @return The common words which the given constraint refuses.
     */
    public static List<String> commonWordsOf(SecurePassword constraint) {
        var words = new ArrayList<String>();

        if (constraint.rejectCommonWords()) {
            words.addAll(COMMON_WORDS);
        }

        words.addAll(Arrays.asList(constraint.additionalCommonWords()));
        return List.copyOf(words);
    }

    /**
     * Returns whether the entire given password, normalized to NFC, without regard to case, is made of runs of the given kinds and of the given words, one
     * after the other, e.g. {@code qwerty123456} of a keyboard walk and a sequence. When it has a word, it may be preceded and followed by together at most 5
     * characters other than letters, e.g. {@code P@ssw0rd2024!} of the word {@code password} and an affix. A word matches also with look-alike characters, e.g.
     * {@code 0} for {@code o}, {@code 1}, {@code !} or {@code l} for {@code i}, {@code 2} for {@code z}, {@code 3} for {@code e}, {@code 4} or {@code @} for
     * {@code a}, {@code 5} or {@code $} for {@code s}, {@code 6} or {@code 9} for {@code g}, {@code 7} for {@code t}, and {@code 8} for {@code b}. A word which
     * {@link #isTooLong(CharSequence)} is ignored.
     *
     * @param password The password.
     * @param runs The kinds of runs to look for.
     * @param words The words to look for, e.g. from {@link #commonWordsOf(SecurePassword)}, {@link #wordsOf(String)} and {@link #wordsOfURL(String)}.
     * @return Whether the entire given password is made of runs of the given kinds and of the given words.
     * @throws IllegalArgumentException When the given password {@link #isTooLong(CharSequence)}.
     */
    public static boolean isMadeOf(String password, Set<Run> runs, Collection<String> words) {
        var codePoints = fold(password).codePoints().toArray();
        var wordLookAlikes = new ArrayList<int[]>(words.size());

        for (var word : words) {
            if (isTooLong(word)) {
                continue;
            }

            var lookAlikes = lookAlikesOf(fold(word).codePoints().toArray());

            if (lookAlikes.length > 0) {
                wordLookAlikes.add(lookAlikes);
            }
        }

        if (runs.isEmpty() && wordLookAlikes.isEmpty()) {
            return false;
        }

        if (codePoints.length > 0 && isMadeOf(codePoints, runs, wordLookAlikes, false)) {
            return true;
        }

        var prefix = countNonLetters(codePoints, 0, 1);
        var suffix = countNonLetters(codePoints, codePoints.length - 1, -1);

        for (var prefixLength = 0; prefixLength <= prefix; prefixLength++) {
            for (var suffixLength = prefixLength == 0 ? 1 : 0; suffixLength <= Math.min(suffix, MAX_AFFIX_LENGTH - prefixLength); suffixLength++) {
                var end = codePoints.length - suffixLength;

                if (prefixLength < end && isMadeOf(Arrays.copyOfRange(codePoints, prefixLength, end), runs, wordLookAlikes, true)) {
                    return true;
                }
            }
        }

        return false;
    }

    /**
     * Returns the words of the given value which a password must not be made of: the value itself, and when it is an email, also the part before the {@code @}.
     *
     * @param value The value, e.g. an email or a name.
     * @return The words of the given value.
     */
    public static List<String> wordsOf(String value) {
        var at = value.lastIndexOf(EMAIL_AT);
        return at > 0 ? List.of(value, value.substring(0, at)) : List.of(value);
    }

    /**
     * Returns the words of the host of the given URL which a password must not be made of: the host in Unicode without trailing dot, and each of its labels but
     * the last, e.g. for {@code https://shop.example.com/app} the words {@code shop.example.com}, {@code shop} and {@code example}. An IP address gives only
     * itself.
     *
     * @param url The absolute URL, e.g. {@link SecuritySettings#getBaseURL()}.
     * @return The words of the host of the given URL, if any.
     */
    public static List<String> wordsOfURL(String url) {
        var uriHost = URI.create(url).getHost();

        if (uriHost == null) {
            return List.of();
        }

        var host = IDN.toUnicode(TRAILING_DOT.matcher(uriHost).replaceFirst(""));

        if (IP_ADDRESS.matcher(host).matches()) {
            return List.of(host);
        }

        var labels = host.split(HOST_LABEL_SEPARATOR);
        var words = new ArrayList<String>(labels.length);
        words.add(host);
        words.addAll(Arrays.asList(labels).subList(0, labels.length - 1));
        return words;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the given value without case. A character may become up to three, e.g. {@code ß} becomes {@code ss}, but only as long as the result has at most
     * {@link #HIGHEST_MAX_LENGTH} code points: else each stays one, because the time to check a password is cubic in its length.
     */
    static String fold(String value) {
        var normalized = normalize(value);
        var folded = normalized.toUpperCase(Locale.ROOT).toLowerCase(Locale.ROOT);

        if (length(folded) <= HIGHEST_MAX_LENGTH) {
            return folded;
        }

        var codePoints = normalized.codePoints().map(Character::toUpperCase).map(Character::toLowerCase).toArray();
        return new String(codePoints, 0, codePoints.length);
    }

    private static int countNonLetters(int[] codePoints, int from, int step) {
        var count = 0;

        for (var index = from; count < MAX_AFFIX_LENGTH && index >= 0 && index < codePoints.length && !Character.isLetter(codePoints[index]); index += step) {
            count++;
        }

        return count;
    }

    private static int[] lookAlikesOf(int[] codePoints) {
        var lookAlikes = new int[codePoints.length];

        for (var index = 0; index < codePoints.length; index++) {
            lookAlikes[index] = lookAlikeOf(codePoints[index]);
        }

        return lookAlikes;
    }

    private static int lookAlikeOf(int codePoint) {
        return switch (codePoint) {
            case '0' -> 'o';
            case '1', '!', 'l' -> 'i';
            case '2' -> 'z';
            case '3' -> 'e';
            case '4', '@' -> 'a';
            case '5', '$' -> 's';
            case '6' -> 'g';
            case '7' -> 't';
            case '8' -> 'b';
            case '9' -> 'g';
            default -> codePoint;
        };
    }

    private static boolean isMadeOf(int[] codePoints, Set<Run> runs, List<int[]> words, boolean needsWord) {
        var length = codePoints.length;
        var lookAlikes = words.isEmpty() ? codePoints : lookAlikesOf(codePoints);
        var reachable = new boolean[length + 1];
        var reachableByWord = new boolean[length + 1];
        reachable[0] = true;

        for (var start = 0; start < length && !reachableByWord[length]; start++) {
            if (reachable[start]) {
                markRunEnds(codePoints, start, runs, reachable);
                markWordEnds(lookAlikes, start, words, reachableByWord);
            }

            if (reachableByWord[start]) {
                markRunEnds(codePoints, start, runs, reachableByWord);
                markWordEnds(lookAlikes, start, words, reachableByWord);
            }
        }

        return reachableByWord[length] || !needsWord && reachable[length];
    }

    private static void markWordEnds(int[] lookAlikes, int start, List<int[]> words, boolean[] reachable) {
        for (var word : words) {
            var end = start + word.length;

            if (end <= lookAlikes.length && Arrays.equals(lookAlikes, start, end, word, 0, word.length)) {
                reachable[end] = true;
            }
        }
    }

    private static void markRunEnds(int[] codePoints, int start, Set<Run> runs, boolean[] reachable) {
        if (runs.contains(Run.REPEAT)) {
            markRepeatEnds(codePoints, start, reachable);
        }

        if (runs.contains(Run.SEQUENCE)) {
            markStepEnds(codePoints, start, reachable, PasswordRules::isSameStep);
        }

        if (runs.contains(Run.KEYBOARD_WALK)) {
            for (var keyboard : KEYBOARDS) {
                markStepEnds(codePoints, start, reachable, keyboard::isNextKey);
            }
        }
    }

    private static void markRepeatEnds(int[] codePoints, int start, boolean[] reachable) {
        for (var unit = 1; start + unit * MIN_REPEATS <= codePoints.length; unit++) {
            var end = start + unit;

            while (end < codePoints.length && codePoints[end] == codePoints[end - unit]) {
                end++;
            }

            for (var repeatEnd = start + unit * MIN_REPEATS; repeatEnd <= end; repeatEnd += unit) {
                reachable[repeatEnd] = true;
            }
        }
    }

    private static void markStepEnds(int[] codePoints, int start, boolean[] reachable, Step step) {
        var end = start + 1;

        while (end < codePoints.length && step.follows(codePoints, start, end)) {
            end++;

            if (end - start >= MIN_RUN_LENGTH) {
                reachable[end] = true;
            }
        }
    }

    private static boolean isSameStep(int[] codePoints, int start, int index) {
        var difference = codePoints[index] - codePoints[index - 1];
        return Math.abs(difference) == 1 && (index == start + 1 || difference == codePoints[start + 1] - codePoints[start]);
    }

    @FunctionalInterface
    private interface Step {

        boolean follows(int[] codePoints, int start, int index);

    }

    /**
     * A keyboard: the position of each key, as row and horizontal offset in quarters of a key, by the folded character it types with and without shift. A key
     * is next to another in the same row one key away, or in the row above or below within the reach.
     */
    private static final class Keyboard {

        private final Map<Integer, int[]> keys = new HashMap<>();
        private final int reach;

        Keyboard(int[] rowOffsets, int reach, String[] rows, String[] shiftedRows) {
            this.reach = reach;

            for (var row = 0; row < rows.length; row++) {
                if (rows[row].length() != shiftedRows[row].length()) {
                    throw new IllegalArgumentException(rows[row] + " " + shiftedRows[row]);
                }

                for (var column = 0; column < rows[row].length(); column++) {
                    var position = new int[] { row, rowOffsets[row] + column * KEY_WIDTH };
                    put(rows[row].charAt(column), position);
                    put(shiftedRows[row].charAt(column), position);
                }
            }
        }

        private void put(char key, int[] position) {
            var folded = fold(String.valueOf(key));

            if (folded.length() == 1) {
                keys.put((int) folded.charAt(0), position);
            }
        }

        boolean isNextKey(int[] codePoints, int start, int index) {
            var previous = keys.get(codePoints[index - 1]);
            var current = keys.get(codePoints[index]);

            if (previous == null || current == null) {
                return false;
            }

            var rows = Math.abs(current[0] - previous[0]);
            var distance = Math.abs(current[1] - previous[1]);
            return rows == 0 ? distance == KEY_WIDTH : rows == 1 && distance <= reach;
        }

    }

}
