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
package org.omnifaces.security.test.securepassword;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.securepassword.TestUsers.ALICE;
import static org.omnifaces.security.test.securepassword.TestUsers.PASSWORD;

import java.io.File;
import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurePassword;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * {@link SecurePassword} in Faces, by the {@code Validator} of the container, and in Jakarta REST: each reason has its own message; the words of the context
 * are the email of the logged-in user, of the user of the password reset link in the request, and the host of the base URL; {@link SecurePassword.Context} adds
 * the named properties of a sign-up form, in Faces by {@code <o:validateBean>}, next to {@code <o:validateEqual>} on the confirmation of the password.
 */
public class SecurePasswordIT extends OmniSecurityIT {

    private static final String GOOD = "correct horse battery staple";
    private static final String GUESSABLE = "This password is too easy to guess.";
    private static final String TOO_SHORT = "Use at least 8 characters.";
    private static final String TOO_LONG = "Use at most 64 characters.";
    private static final String LOCAL_PART = ALICE.substring(0, ALICE.indexOf('@'));
    private static final String HOST = "securepasswordtest.example.com";
    private static final String HOST_LABEL = "securepasswordtest";
    private static final String CHANGE_PAGE = "user/change.xhtml";
    private static final String RESET_PAGE = TestConfig.PASSWORD_RESET_PAGE.substring(1);
    private static final String SIGN_UP_PAGE = "signup.xhtml";
    private static final String BOB = "bob.the.builder@example.com";
    private static final String BOB_NAME = "Bob The Builder Junior";
    private static final String PASSWORD_VIOLATION = "password=";
    private static final String NOT_CONFIRMED = "Repeat the same password.";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(SecurePasswordIT.class).addAsLibrary(new File(System.getProperty("omnifaces.jar")));
    }

    private void login() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", ALICE, "password", PASSWORD)).body());
    }

    private String change(String password) {
        return submit(CHANGE_PAGE, Map.of("password", password), "change").body();
    }

    private String signUp(String email, String name, String password) {
        return signUp(email, name, password, password);
    }

    private String signUp(String email, String name, String password, String confirm) {
        return submit(SIGN_UP_PAGE, Map.of("email", email, "name", name, "password", password, "confirm", confirm), "signUp").body();
    }

    @Test
    void changePageExplainsEachReason() {
        login();
        assertShows(TOO_SHORT, change("short"));
        assertShows(TOO_LONG, change("x".repeat(65)));
        assertShows(GUESSABLE, change("PasswordPassword"));
        assertShows(PasswordForm.ACCEPTED, change(GOOD));
    }

    @Test
    void changePageRefusesEmailOfLoggedInUserAndHostOfBaseURL() {
        login();
        assertShows(GUESSABLE, change(ALICE.toUpperCase()));
        assertShows(GUESSABLE, change(LOCAL_PART));
        assertShows(GUESSABLE, change(HOST));
        assertShows(GUESSABLE, change(HOST_LABEL));
    }

    @Test
    void resetPageRefusesEmailOfUserOfLinkInRequest() {
        var token = tokenOf(post("link", Map.of("email", ALICE)).body());
        var page = RESET_PAGE + "?" + TOKEN_PARAMETER + token;
        assertShows(GUESSABLE, submit(page, Map.of("password", LOCAL_PART), "reset").body());
        assertShows(PasswordForm.ACCEPTED, submit(page, Map.of("password", GOOD), "reset").body());
        assertShows(PasswordForm.ACCEPTED, submit(RESET_PAGE, Map.of("password", LOCAL_PART), "reset").body());
    }

    @Test
    void signUpPageRefusesNamedPropertiesByWholeBean() {
        assertShowsOnce(GUESSABLE, signUp(BOB, BOB_NAME, BOB_NAME.toLowerCase()));
        assertShowsOnce(GUESSABLE, signUp(BOB, BOB_NAME, "bob.the.builder"));
        assertShowsOnce(TOO_SHORT, signUp(BOB, BOB_NAME, "short"));
        assertShowsOnce(GUESSABLE, signUp(BOB, BOB_NAME, "PasswordPassword"));
        assertShowsOnce(PasswordForm.ACCEPTED, signUp(BOB, BOB_NAME, GOOD));
    }

    @Test
    void signUpPageRefusesOtherConfirmation() {
        assertShowsOnce(NOT_CONFIRMED, signUp(BOB, BOB_NAME, GOOD, GOOD.toUpperCase()));
    }

    @Test
    void validatorReportsOnPasswordProperty() {
        assertEquals(PASSWORD_VIOLATION + TOO_SHORT, post("validate", Map.of("password", "short")).body());
        assertEquals(PASSWORD_VIOLATION + GUESSABLE, post("signup", Map.of("email", BOB, "name", BOB_NAME, "password", BOB)).body());
        assertEquals("", post("signup", Map.of("email", BOB, "name", BOB_NAME, "password", GOOD)).body());
    }

    @Test
    void validatorUsesLoggedInUser() {
        assertEquals("", post("validate", Map.of("password", ALICE)).body());
        login();
        assertEquals(PASSWORD_VIOLATION + GUESSABLE, post("validate", Map.of("password", ALICE)).body());
    }

    @Test
    void contextWithoutSecurePasswordIsDeclarationError() {
        assertEquals("ConstraintDeclarationException", post("broken", Map.of()).body());
    }

    @Test
    void restAnswers400OnViolation() {
        assertEquals(400, post("api/password", Map.of("password", "short")).statusCode());
        assertEquals(204, post("api/password", Map.of("password", GOOD)).statusCode());
        assertEquals(400, post("api/signup", Map.of("email", BOB, "name", BOB_NAME, "password", BOB_NAME)).statusCode());
        assertEquals(204, post("api/signup", Map.of("email", BOB, "name", BOB_NAME, "password", GOOD)).statusCode());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void assertShows(String message, String body) {
        assertTrue(body.contains(message), body);
    }

    private static void assertShowsOnce(String message, String body) {
        assertShows(message, body);
        assertEquals(body.indexOf(message), body.lastIndexOf(message), body);
    }

}
