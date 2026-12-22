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
package org.omnifaces.security.forms;

import org.omnifaces.security.SecurePassword;

/**
 * Forms with {@link SecurePassword.Context} outside the package of its validator, whose classes are not public.
 */
public final class ContextForms {

    public static final String EMAIL = "alice.example@example.com";

    private ContextForms() {
        throw new AssertionError();
    }

    @SecurePassword.Context(words = "email")
    static class GetterForm {

        private final String secret;

        GetterForm(String secret) {
            this.secret = secret;
        }

        public String getEmail() {
            return EMAIL;
        }

        @SecurePassword
        public String getPassword() {
            return secret;
        }

    }

    @SecurePassword.Context(words = "email")
    static class TwoPasswordsForm {

        @SuppressWarnings("unused")
        private final String email = EMAIL;

        @SecurePassword
        @SuppressWarnings("unused")
        private final String password;

        @SecurePassword
        @SuppressWarnings("unused")
        private final String confirm;

        TwoPasswordsForm(String password, String confirm) {
            this.password = password;
            this.confirm = confirm;
        }

    }

    @SecurePassword.Context(words = "email")
    static class ProtectedGetterForm {

        @SuppressWarnings("unused")
        private final String email = EMAIL;

        private final String secret = EMAIL;

        @SecurePassword
        protected String getNewPassword() {
            return secret;
        }

    }

    @SecurePassword.Context(words = "email")
    static class StaticPasswordForm {

        @SecurePassword
        @SuppressWarnings("unused")
        private static final String PASSWORD = EMAIL;

        @SuppressWarnings("unused")
        private final String email = EMAIL;

    }

    @SecurePassword.Context(words = " ")
    static class BlankWordForm {

        @SecurePassword
        @SuppressWarnings("unused")
        private String password;

    }

    @SecurePassword.Context(words = "email")
    static class AcronymForm {

        public String getEmail() {
            return EMAIL;
        }

        @SecurePassword
        public String getPINCode() {
            return EMAIL;
        }

    }

    @SecurePassword.Context(words = "email")
    static class FailingGetterForm {

        @SecurePassword
        @SuppressWarnings("unused")
        private final String password = EMAIL;

        public String getEmail() {
            throw new UnsupportedOperationException();
        }

    }

    public static Object getterForm(String password) {
        return new GetterForm(password);
    }

    public static Object twoPasswordsForm(String password, String confirm) {
        return new TwoPasswordsForm(password, confirm);
    }

    public static Object protectedGetterForm() {
        return new ProtectedGetterForm();
    }

    public static Object staticPasswordForm() {
        return new StaticPasswordForm();
    }

    public static Object acronymForm() {
        return new AcronymForm();
    }

    public static Object failingGetterForm() {
        return new FailingGetterForm();
    }

    public static Class<?> blankWordForm() {
        return BlankWordForm.class;
    }

}
