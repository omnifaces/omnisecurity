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
package org.omnifaces.security.test.maxloginfailures;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.Map;
import java.util.UUID;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.mfa.AccountServlet;
import org.omnifaces.security.test.mfa.AuthenticatorApp;
import org.omnifaces.security.test.mfa.TestMailer;

/**
 * A password is blocked after {@code maxLoginFailures} failures in a row, until a password reset.
 */
public class MaxLoginFailuresIT extends OmniSecurityIT {

    private static final String SUCCESS = "SUCCESS";
    private static final String SEND_FAILURE = "SEND_FAILURE";
    private static final String PASSWORD = "secret";
    private static final String NEW_PASSWORD = "new secret";
    private static final String WRONG_PASSWORD = "wrong";
    private static final String WRONG_CODE = "wrong";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(MaxLoginFailuresIT.class).addClasses(AccountServlet.class, TestMailer.class);
    }

    @Test
    void passwordIsBlockedUntilReset() {
        var email = createUser();
        failLogins(email, TestConfig.MAX_LOGIN_FAILURES);
        assertEquals(SEND_FAILURE, login(email, PASSWORD));
        assertEquals("true", post("reset", Map.of("token", createToken(LinkKind.PASSWORD_RESET, email), "password", NEW_PASSWORD)).body());
        assertEquals(SUCCESS, login(email, NEW_PASSWORD));
    }

    @Test
    void loginSetsCountBackBeforeMaximum() {
        var email = createUser();

        for (var round = 0; round < 2; round++) {
            failLogins(email, TestConfig.MAX_LOGIN_FAILURES - 1);
            assertEquals(SUCCESS, login(email, PASSWORD));
            newBrowser();
        }
    }

    @Test
    void failuresCountPerUser() {
        failLogins(createUser(), TestConfig.MAX_LOGIN_FAILURES);
        assertEquals(SUCCESS, login(createUser(), PASSWORD));
    }

    @Test
    void magicLinkLogsInWhilePasswordIsBlockedAndDoesNotUnblockIt() {
        var email = createUser();
        failLogins(email, TestConfig.MAX_LOGIN_FAILURES);
        assertEquals(SUCCESS, post("link", Map.of("token", createToken(LinkKind.MAGIC_LINK, email))).body());
        newBrowser();
        assertEquals(SEND_FAILURE, login(email, PASSWORD));
    }

    @Test
    void wrongPasswordsOfPasswordChangeCount() {
        var email = createUser();
        assertEquals(SUCCESS, login(email, PASSWORD));

        for (var failure = 0; failure < TestConfig.MAX_LOGIN_FAILURES; failure++) {
            assertEquals("false", changePassword(WRONG_PASSWORD));
        }

        assertEquals("false", changePassword(PASSWORD));
        newBrowser();
        assertEquals(SEND_FAILURE, login(email, PASSWORD));
    }

    @Test
    void wrongCodesCountAndRightPasswordAloneDoesNotSetCountBack() {
        var email = createUser();
        var app = enableMfa(email);

        for (var failure = 0; failure < TestConfig.MAX_LOGIN_FAILURES; failure++) {
            newBrowser();
            assertEquals(SEND_FAILURE, login(email, PASSWORD));
            assertEquals("PENDING", post("pending", Map.of()).body());
            assertEquals(SEND_FAILURE, code(WRONG_CODE));
        }

        newBrowser();
        assertEquals(SEND_FAILURE, login(email, PASSWORD));
        assertEquals("NONE", post("pending", Map.of()).body());

        post("link", Map.of("token", createToken(LinkKind.MAGIC_LINK, email)));
        assertEquals(SUCCESS, code(app.nextCode()));
        newBrowser();
        login(email, PASSWORD);
        assertEquals("NONE", post("pending", Map.of()).body());
    }

    @Test
    void rightPasswordOfPasswordChangeDoesNotSetCountOfWrongCodesBack() {
        var email = createUser();
        enableMfa(email);

        for (var failure = 1; failure < TestConfig.MAX_LOGIN_FAILURES; failure++) {
            assertEquals("false", disableMfa(WRONG_CODE));
        }

        assertEquals("true", changePassword(PASSWORD));
        assertEquals("false", disableMfa(WRONG_CODE));
        newBrowser();
        login(email, NEW_PASSWORD);
        assertEquals("NONE", post("pending", Map.of()).body());
    }

    @Test
    void loginWhichWaitsForCodeEndsWhenPasswordGetsBlocked() {
        var email = createUser();
        var app = enableMfa(email);
        newBrowser();
        login(email, PASSWORD);

        for (var failure = 0; failure < TestConfig.MAX_LOGIN_FAILURES; failure++) {
            assertEquals(SEND_FAILURE, code(WRONG_CODE));
        }

        assertEquals(SEND_FAILURE, code(app.nextCode()));
    }

    @Test
    void rightCodeSetsCountBack() {
        var email = createUser();
        var app = enableMfa(email);

        newBrowser();
        failLogins(email, TestConfig.MAX_LOGIN_FAILURES - 1);
        login(email, PASSWORD);
        assertEquals(SUCCESS, code(app.nextCode()));
        newBrowser();
        failLogins(email, TestConfig.MAX_LOGIN_FAILURES - 1);
        login(email, PASSWORD);
        assertEquals("PENDING", post("pending", Map.of()).body());
    }

    private String createUser() {
        var email = UUID.randomUUID() + "@example.com";
        assertEquals(200, post("create", Map.of("email", email, "password", PASSWORD)).statusCode());
        return email;
    }

    private AuthenticatorApp enableMfa(String email) {
        assertEquals(SUCCESS, login(email, PASSWORD));
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        assertNotEquals("", post("enable", Map.of("password", PASSWORD, "code", app.nextCode())).body());
        return app;
    }

    private void failLogins(String email, int count) {
        for (var failure = 0; failure < count; failure++) {
            assertEquals(SEND_FAILURE, login(email, WRONG_PASSWORD));
        }
    }

    private String login(String email, String password) {
        return post("login", Map.of("email", email, "password", password)).body();
    }

    private String code(String code) {
        return post("code", Map.of("code", code)).body();
    }

    private String changePassword(String password) {
        return post("changepassword", Map.of("password", password, "newPassword", NEW_PASSWORD)).body();
    }

    private String disableMfa(String code) {
        return post("disable", Map.of("code", code)).body();
    }

    private String createToken(LinkKind kind, String email) {
        return tokenOf(post("createlink", Map.of("kind", kind.name(), "email", email)).body());
    }

}
