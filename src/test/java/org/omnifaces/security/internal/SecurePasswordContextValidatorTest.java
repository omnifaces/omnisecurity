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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.List;

import jakarta.validation.ConstraintDeclarationException;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurePassword;
import org.omnifaces.security.forms.ContextForms;

/**
 * {@link SecurePassword.Context} refuses a {@link SecurePassword} property which equals a named word property, or the local part of an email, without regard to
 * case, and reports it on the password property; a class without such a property, or a word which names no property, is a declaration error.
 */
class SecurePasswordContextValidatorTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final int HUGE_LENGTH = 100_000;
    private static final String GUESSABLE = PasswordRules.GUESSABLE_MESSAGE;
    private static final String EMAIL = "alice.example@example.com";
    private static final String NAME = "Alice Wonderland";
    private static final String EMAIL_OF_FORMS = ContextForms.EMAIL;

    @SecurePassword.Context(words = { "email", "name" })
    static class FieldForm {

        @SuppressWarnings("unused")
        private final String email;

        @SuppressWarnings("unused")
        private final String name;

        @SecurePassword
        private final String password;

        FieldForm(String email, String name, String password) {
            this.email = email;
            this.name = name;
            this.password = password;
        }

    }

    @SecurePassword.Context(words = "email")
    public static class GetterForm {

        private final String password;

        public GetterForm(String password) {
            this.password = password;
        }

        public String getEmail() {
            return EMAIL;
        }

        @SecurePassword
        public String getNewPassword() {
            return password;
        }

    }

    public static class SubForm extends GetterForm {

        public SubForm(String password) {
            super(password);
        }

    }

    @SecurePassword.Context(words = "email")
    public record RecordForm(String email, @SecurePassword String password) {
    }

    @SecurePassword.Context(words = "email")
    public static class ActionForm {

        @SuppressWarnings("unused")
        private final String email = EMAIL;

        @SecurePassword
        @SuppressWarnings("unused")
        private final String password;

        public ActionForm(String password) {
            this.password = password;
        }

        public void email() {
            throw new AssertionError("Validation called an action.");
        }

    }

    @SecurePassword.Context(words = "email")
    static class NoPasswordForm {

        @SuppressWarnings("unused")
        private String email;

    }

    @SecurePassword.Context(words = "emial")
    static class TypoForm {

        @SecurePassword
        @SuppressWarnings("unused")
        private String password;

    }

    @SecurePassword.Context(words = {})
    static class NoWordsForm {
    }

    @Test
    void passwordEqualToWordIsRefusedOnPasswordNode() {
        assertEquals(List.of(GUESSABLE + "@password"), violations(new FieldForm(EMAIL, NAME, EMAIL.toUpperCase())));
        assertEquals(List.of(GUESSABLE + "@password"), violations(new FieldForm(EMAIL, NAME, "ALICE.EXAMPLE")));
        assertEquals(List.of(GUESSABLE + "@password"), violations(new FieldForm(EMAIL, NAME, "alice wonderland")));
    }

    @Test
    void passwordMadeOfWordsAndRunsIsRefused() {
        assertEquals(List.of(GUESSABLE + "@password"), violations(new FieldForm(EMAIL, NAME, "Alice Wonderland 2024")));
        assertEquals(List.of(GUESSABLE + "@password"), violations(new FieldForm(EMAIL, NAME, "4lice.ex4mple!")));
        assertEquals(List.of(GUESSABLE + "@password"), violations(new FieldForm(EMAIL, NAME, "alice.exampleqwerty")));
    }

    @Test
    void passwordGuessableWithoutWordsIsLeftToSecurePassword() {
        assertEquals(List.of(), violations(new FieldForm(EMAIL, NAME, "Password2024!")));
        assertEquals(List.of(), violations(new FieldForm(EMAIL, NAME, "qwerty123456")));
    }

    @Test
    void passwordOfRefusedLengthIsLeftToSecurePassword() {
        assertEquals(List.of(), violations(new FieldForm(EMAIL, NAME, "alice")));
        assertTimeoutPreemptively(TIMEOUT, () -> assertEquals(List.of(), violations(new FieldForm(EMAIL, NAME, "a".repeat(HUGE_LENGTH)))));
    }

    @Test
    void hugePasswordAndWordsAreNotLookedAt() {
        var huge = "a" + "\u0301\u0323".repeat(HUGE_LENGTH);
        assertTimeoutPreemptively(TIMEOUT, () -> {
            assertEquals(List.of(), violations(new FieldForm(EMAIL, NAME, huge)));
            assertEquals(List.of(), violations(new FieldForm(huge, huge, "mild breeze over a harbor")));
        });
    }

    @Test
    void passwordOtherThanWordsIsValid() {
        assertEquals(List.of(), violations(new FieldForm(EMAIL, NAME, "alice in wonderland")));
        assertEquals(List.of(), violations(new FieldForm(null, null, NAME)));
        assertEquals(List.of(), violations(new FieldForm(EMAIL, NAME, null)));
    }

    @Test
    void nullBeanIsValid() {
        assertTrue(validator(FieldForm.class).isValid(null, new Violations().context));
    }

    @Test
    void getterIsFoundAlsoInSuperclass() {
        assertEquals(List.of(GUESSABLE + "@newPassword"), violations(new GetterForm(EMAIL)));
        assertEquals(List.of(GUESSABLE + "@newPassword"), violations(new SubForm(EMAIL)));
        assertEquals(List.of(), violations(new SubForm(NAME)));
    }

    @Test
    void recordIsReadByAccessors() {
        assertEquals(List.of(GUESSABLE + "@password"), violations(new RecordForm(EMAIL, EMAIL)));
        assertEquals(List.of(), violations(new RecordForm(EMAIL, NAME)));
    }

    @Test
    void publicGetterOfNonPublicClassInOtherPackageIsRead() {
        assertEquals(List.of(GUESSABLE + "@password"), violations(ContextForms.getterForm(ContextForms.EMAIL)));
        assertEquals(List.of(), violations(ContextForms.getterForm(NAME)));
    }

    @Test
    void propertyWhichStartsWithAcronymKeepsItsCase() {
        assertEquals(List.of(GUESSABLE + "@PINCode"), violations(ContextForms.acronymForm()));
    }

    @Test
    void failingGetterIsReportedByName() {
        var exception = assertThrows(IllegalStateException.class, () -> violations(ContextForms.failingGetterForm()));
        assertTrue(exception.getMessage().contains("property email"), exception.getMessage());
    }

    @Test
    void eachSecurePasswordPropertyIsChecked() {
        assertEquals(List.of(GUESSABLE + "@password", GUESSABLE + "@confirm"), violations(ContextForms.twoPasswordsForm(EMAIL_OF_FORMS, EMAIL_OF_FORMS)));
        assertEquals(List.of(GUESSABLE + "@confirm"), violations(ContextForms.twoPasswordsForm(NAME, EMAIL_OF_FORMS)));
    }

    @Test
    void voidMethodOfWordNameIsNoGetter() {
        assertEquals(List.of(GUESSABLE + "@password"), violations(new ActionForm(EMAIL)));
    }

    @Test
    void securePasswordWithoutPublicGetterOrFieldOfItsNameFails() {
        assertThrows(ConstraintDeclarationException.class, () -> violations(ContextForms.protectedGetterForm()));
    }

    @Test
    void staticSecurePasswordDoesNotCount() {
        assertThrows(ConstraintDeclarationException.class, () -> violations(ContextForms.staticPasswordForm()));
    }

    @Test
    void blankWordFails() {
        assertThrows(ConstraintDeclarationException.class, () -> validator(ContextForms.blankWordForm()));
    }

    @Test
    void classWithoutSecurePasswordFails() {
        assertThrows(ConstraintDeclarationException.class, () -> violations(new NoPasswordForm()));
    }

    @Test
    void wordWithoutPropertyFails() {
        assertThrows(ConstraintDeclarationException.class, () -> violations(new TypoForm()));
    }

    @Test
    void noWordsFails() {
        assertThrows(ConstraintDeclarationException.class, () -> validator(NoWordsForm.class));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static List<String> violations(Object form) {
        var violations = new Violations();
        var valid = validator(form.getClass()).isValid(form, violations.context);
        assertEquals(violations.recorded().isEmpty(), valid);
        return violations.recorded();
    }

    private static SecurePasswordContextValidator validator(Class<?> type) {
        var validator = new SecurePasswordContextValidator();
        var annotated = type;

        while (!annotated.isAnnotationPresent(SecurePassword.Context.class)) {
            annotated = annotated.getSuperclass();
        }

        validator.initialize(annotated.getAnnotation(SecurePassword.Context.class));
        return validator;
    }

}
