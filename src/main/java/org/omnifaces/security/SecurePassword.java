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
package org.omnifaces.security;

import static java.lang.annotation.ElementType.ANNOTATION_TYPE;
import static java.lang.annotation.ElementType.FIELD;
import static java.lang.annotation.ElementType.METHOD;
import static java.lang.annotation.ElementType.PARAMETER;
import static java.lang.annotation.ElementType.TYPE;
import static java.lang.annotation.RetentionPolicy.RUNTIME;

import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.Target;

import jakarta.validation.Constraint;
import jakarta.validation.ConstraintDeclarationException;
import jakarta.validation.Payload;

import org.omnifaces.security.internal.PasswordRules;
import org.omnifaces.security.internal.SecurePasswordContextValidator;
import org.omnifaces.security.internal.SecurePasswordValidator;

/**
 * Jakarta Validation constraint for a new password, designed based on section 3.1.1.2 of NIST SP 800-63B rev 4, without composition rules such as a minimum of
 * digits, capital letters or special characters. It normalizes the password to NFC, the same way {@link SecurityPasswords#hash(String)} does, and refuses it
 * when:
 * <ul>
 * <li>it has fewer than {@link #min()} or more than {@link #max()} Unicode code points;</li>
 * <li>the entire password, without regard to case, is made of repeats, sequences, keyboard walks and common words, e.g. {@code passwordpassword},
 * {@code qwerty123456} or {@code P@ssw0rd2024!}, each by its own attribute, and of the words of the context: the email of the logged-in user, or of the user of
 * the password reset link or the link which undoes an email change in the request parameter {@link SecurityConfig#tokenParameter()}, the part of that email
 * before the {@code @}, and the host of {@link SecurityConfig#baseURL()} and its labels but the last. Words match without regard to accents, and also with
 * look-alike characters, such as {@code 0} for {@code o} or {@code @} for {@code a}. Adding up to 5 characters other than letters to a word, a sequence or a
 * keyboard walk, before and after together, does not help: {@code password2024!} and {@code qwerty12} are refused as well.</li>
 * </ul>
 * Each case has its own message, so the user learns why. The default {@link #min()} of 8 is what NIST allows when the password is only one factor of
 * multi-factor authentication: set {@code min = 15} when the password is the only factor, as NIST requires. NIST also asks to compare the password with a
 * blocklist of breached passwords and dictionary words; the common words are a short list of base words, not such a blocklist. Add a constraint of your own for
 * that, e.g. a check against a breach service. A {@code null} value is valid: add {@code @NotNull} when the password is required. Use it on the new password of
 * the forms for sign-up, {@link SecurityAuthenticator#changePassword(String, String)}, {@link SecurityAuthenticator#resetPassword(String, String)} and
 * {@link SecurityAuthenticator#undoEmailChange(String, String)}, never on the login form: a password set before still logs in.
 *
 * <pre>
 *
 * &#64;NotNull
 * &#64;SecurePassword
 * private String newPassword;
 * </pre>
 *
 * An endpoint of Jakarta REST which takes the token of such a link needs it in the query string, by {@code @QueryParam}: not every server also returns a
 * {@code @FormParam} by {@code HttpServletRequest#getParameter}, and the email of the user is then not refused.
 * <p>
 * On sign-up, no user exists yet: name the properties with the other words of the form by {@link Context} on the class.
 * <p>
 * The words of the context need a request of the application and its CDI container; without either, e.g. in a batch job, it checks only the length, the runs
 * and the common words. They are looked up once per request. When the {@link SecurityUserStore}, the {@link SecurityTokenStore}, the
 * {@link SecurityConfig#baseURL()} or the {@link SecurityConfig#tokenParameter()} throws, the exception propagates from the validation.
 */
@Documented
@Constraint(validatedBy = SecurePasswordValidator.class)
@Target({ FIELD, METHOD, PARAMETER, ANNOTATION_TYPE })
@Retention(RUNTIME)
public @interface SecurePassword {

    /**
     * Returns the least number of Unicode code points. NIST requires 15 when the password is the only factor of authentication, and allows 8 when it is only
     * part of multi-factor authentication.
     *
     * @return The least number of Unicode code points, at least 8. Defaults to {@code 8}.
     */
    int min() default 8;

    /**
     * Returns the most number of Unicode code points. NIST advises to permit at least 64. A password of more than 1,024 {@code char}s before normalization is
     * refused as too long, whatever this returns.
     *
     * @return The most number of Unicode code points, at least 64 and at most 256. Defaults to {@code 64}.
     */
    int max() default 64;

    /**
     * Returns whether to refuse a password made of repeated parts, e.g. {@code aaaaaaaa}, {@code abcabcabc} or {@code passwordpassword}.
     *
     * @return Whether to refuse a password made of repeated parts. Defaults to {@code true}.
     */
    boolean rejectRepeats() default true;

    /**
     * Returns whether to refuse a password made of runs of at least 3 characters, each one code point above or each one below the one before, e.g.
     * {@code 123456789} or {@code abcdefgh}.
     *
     * @return Whether to refuse a password made of sequences. Defaults to {@code true}.
     */
    boolean rejectSequences() default true;

    /**
     * Returns whether to refuse a password made of runs of at least 3 characters, each on a key next to the one before, shift ignored, on a QWERTY, AZERTY,
     * QWERTZ or ЙЦУКЕН keyboard or the numeric keypad, e.g. {@code qwertyuiop}, {@code 1q2w3e4r} or {@code 1qaz2wsx}.
     *
     * @return Whether to refuse a password made of keyboard walks. Defaults to {@code true}.
     */
    boolean rejectKeyboardWalks() default true;

    /**
     * Returns whether to refuse a password made of common words, such as {@code password}, {@code welcome}, {@code iloveyou} or {@code dragon}, e.g.
     * {@code p4ssw0rd}, {@code Welcome2024!} or {@code iloveyoudragon}. They are words which occur often in breached passwords, in many languages of Europe,
     * the Middle East, Asia and Africa, also as typed in Latin letters, e.g. {@code woaini} or {@code habibi}. Names of people are left out, unless they are
     * also a common word or the name of a deity.
     *
     * @return Whether to refuse a password made of common words. Defaults to {@code true}.
     */
    boolean rejectCommonWords() default true;

    /**
     * Returns the words to refuse in addition to the common words, e.g. the name of the application or the company. They count also when
     * {@link #rejectCommonWords()} is {@code false}. They are base words, not a blocklist of breached passwords: add a constraint of your own for that, e.g. a
     * check against a breach service.
     *
     * @return The words to refuse in addition to the common words. Defaults to none.
     */
    String[] additionalCommonWords() default {};

    /**
     * Returns the message when the password has fewer than {@link #min()} Unicode code points. It may refer to {@code {min}} and {@code {max}}.
     *
     * @return The message when the password is too short. Defaults to {@code Use at least {min} characters.}
     */
    String tooShortMessage() default "Use at least {min} characters.";

    /**
     * Returns the message when the password has more than {@link #max()} Unicode code points. It may refer to {@code {min}} and {@code {max}}.
     *
     * @return The message when the password is too long. Defaults to {@code Use at most {max} characters.}
     */
    String tooLongMessage() default "Use at most {max} characters.";

    /**
     * Returns the message when the password is made of repeats, sequences, keyboard walks, common words or words of the context.
     *
     * @return The message when the password is too easy to guess. Defaults to {@code This password is too easy to guess.}
     */
    String message() default PasswordRules.GUESSABLE_MESSAGE;

    /**
     * Returns the validation groups.
     *
     * @return The validation groups. Defaults to none.
     */
    Class<?>[] groups() default {};

    /**
     * Returns the payload.
     *
     * @return The payload. Defaults to none.
     */
    Class<? extends Payload>[] payload() default {};

    /**
     * Jakarta Validation constraint on a class with a {@link SecurePassword} property, which refuses that password when it is made of, by the rules of
     * {@link SecurePassword}, the values of the named {@link #words()} properties, or, for an email, its part before the {@code @}, e.g. {@code Alice1985!} for
     * the name {@code Alice}. Use it on a sign-up form, where no user exists yet. It refuses only a password which these words make guessable;
     * {@link SecurePassword} on the property refuses the rest. The violation is reported on the {@link SecurePassword} property.
     *
     * <pre>
     * &#64;SecurePassword.Context(words = { "email", "name" })
     * public class YourSignUpForm {
     *
     *     &#64;NotNull
     *     &#64;Email
     *     private String email;
     *
     *     &#64;NotNull
     *     private String name;
     *
     *     &#64;NotNull
     *     &#64;SecurePassword
     *     private String password;
     *
     *     // Getters and setters.
     * }
     * </pre>
     *
     * A property is read by its public getter, else by its field. A CDI bean, such as a request scoped form, needs getters: its client proxy holds no state in
     * its fields. In Faces, a constraint on a class runs by OmniFaces {@code <o:validateBean value="#{bean}">} in the form. Without OmniFaces, it runs by
     * {@code <f:validateWholeBean>}, which needs the context parameter {@code jakarta.faces.validator.ENABLE_VALIDATE_WHOLE_BEAN} set to {@code true}, and on
     * MyFaces a validation group other than {@code Default}. In Jakarta REST, it runs by {@code @Valid}.
     * <p>
     * Validation throws {@link ConstraintDeclarationException} when {@link #words()} is empty or has a blank name, when the class has no {@link SecurePassword}
     * field or getter, when a {@link SecurePassword} getter is not public and the class has no field of its name, or when a property of {@link #words()} does
     * not exist.
     */
    @Documented
    @Constraint(validatedBy = SecurePasswordContextValidator.class)
    @Target(TYPE)
    @Retention(RUNTIME)
    @interface Context {

        /**
         * Returns the names of the properties whose values the password must not be made of, e.g. {@code email} and {@code name}.
         *
         * @return The names of the properties whose values the password must not be made of, at least one.
         */
        String[] words();

        /**
         * Returns the message when the password is made of the {@link #words()}.
         *
         * @return The message when the password is too easy to guess. Defaults to {@code This password is too easy to guess.}
         */
        String message() default PasswordRules.GUESSABLE_MESSAGE;

        /**
         * Returns the validation groups.
         *
         * @return The validation groups. Defaults to none.
         */
        Class<?>[] groups() default {};

        /**
         * Returns the payload.
         *
         * @return The payload. Defaults to none.
         */
        Class<? extends Payload>[] payload() default {};

    }

}
