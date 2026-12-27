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
package org.omnifaces.security.test.verifieduser;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.omnifaces.security.test.verifieduser.AccountServlet.NONE;
import static org.omnifaces.security.test.verifieduser.AccountServlet.REFUSED;
import static org.omnifaces.security.test.verifieduser.TestConfig.LANDING_PAGE;
import static org.omnifaces.security.test.verifieduser.TestConfig.LOGIN_PAGE;

import java.net.http.HttpResponse;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.mfa.AuthenticatorApp;
import org.omnifaces.security.test.verifieduser.AccountServlet.Change;

/**
 * A user whom the application verified by itself logs in without password, as by any other login: with a new session ID, with remember me when asked, and to
 * the page which needed login. It needs no second step: a user who has MFA is asked for no code, and one who must have it and has none is logged in as long as
 * the session lasts, but gets no remember me. The user as stored now decides: one who is gone or whose email is not verified is refused, which leaves a login
 * alone. A password login of a user who must have MFA offers the setup only when the user allows that.
 */
public class VerifiedUserIT extends OmniSecurityIT {

    private static final String SUCCESS = AuthenticationStatus.SUCCESS.name();
    private static final String SEND_FAILURE = AuthenticationStatus.SEND_FAILURE.name();
    private static final String LOGIN = "login";
    private static final String LOGIN_AND_REDIRECT = "loginandredirect";
    private static final String OTHER_PAGE = "/user/other";
    private static final String RECOVERY_CODES = "10";
    private static final String WAITS_FOR_CODE = "true false";
    private static final String WAITS_FOR_SETUP = "false true";
    private static final String WAITS_FOR_NOTHING = "false false";

    private final AtomicInteger users = new AtomicInteger();

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(VerifiedUserIT.class);
    }

    @Test
    void verifiedUserIsLoggedInWithoutRememberMe() {
        var email = createUser();
        assertEquals(SUCCESS, login(LOGIN, email, Change.NONE).body());
        assertLoggedIn(email);
        assertFalse(cookies().containsKey(REMEMBER_ME_COOKIE));
    }

    @Test
    void rememberMeLogsInAgain() {
        var email = createUser();
        assertEquals(SUCCESS, loginAndRememberMe(email, Change.NONE).body());
        expireSession();
        assertLoggedIn(email);
    }

    @Test
    void sessionIdChanges() {
        var email = createUser();
        get(OTHER_PAGE);
        var before = cookies().get(SESSION_COOKIE);
        login(LOGIN, email, Change.NONE);
        assertNotEquals(before, cookies().get(SESSION_COOKIE));
    }

    @Test
    void redirectsToPageWhichNeededLoginElseToLandingPage() {
        var email = createUser();
        assertEquals(LANDING_PAGE, redirectPath(login(LOGIN_AND_REDIRECT, email, Change.NONE)));
        newBrowser();
        assertEquals(LOGIN_PAGE, redirectPath(get(OTHER_PAGE)));
        assertEquals(OTHER_PAGE, redirectPath(login(LOGIN_AND_REDIRECT, email, Change.NONE)));
    }

    @Test
    void userWhoIsGoneIsRefused() {
        assertRefused(Change.DELETE);
    }

    @Test
    void userWithUnverifiedEmailIsRefused() {
        assertRefused(Change.UNVERIFY);
    }

    @Test
    void userWhosePasswordIsResetAfterItsCheckIsRefused() {
        assertRefused(Change.RESET_PASSWORD);
    }

    @Test
    void nobodyIsRefused() {
        assertEquals(SEND_FAILURE, post("loginnobody", Map.of()).body());
        assertNotLoggedIn();
    }

    @Test
    void refusalLeavesLoginAlone() {
        var email = createUser();
        login(LOGIN, email, Change.NONE);
        assertEquals(SEND_FAILURE, login(LOGIN, createUser(), Change.UNVERIFY).body());
        assertLoggedIn(email);
    }

    @Test
    void userWithMfaIsLoggedInWithoutCode() {
        var email = createUser();
        assertEquals(SUCCESS, loginAndRememberMe(email, Change.HAVE_MFA).body());
        assertEquals(WAITS_FOR_NOTHING, pending());
        assertLoggedIn(email);
        expireSession();
        assertLoggedIn(email);
    }

    @Test
    void userWhoMustHaveMfaIsLoggedInWithoutSetupAndWithoutRememberMe() {
        var email = createUser();
        assertEquals(SUCCESS, loginAndRememberMe(email, Change.REQUIRE_MFA).body());
        assertEquals(WAITS_FOR_NOTHING, pending());
        assertFalse(cookies().containsKey(REMEMBER_ME_COOKIE));
        assertLoggedIn(email);
        assertLoggedIn(email);
    }

    @Test
    void userWhoMustHaveMfaStaysLoggedInAfterPasswordChange() {
        var email = createUser();
        login(LOGIN, email, Change.REQUIRE_MFA);
        assertEquals("true", post("changepassword", Map.of()).body());
        assertLoggedIn(email);
    }

    @Test
    void userWhoMustHaveMfaStaysLoggedInWhenTurningItOnAndOff() {
        var email = createUser();
        login(LOGIN, email, Change.REQUIRE_MFA);
        post("forbidsetup", Map.of("email", email));
        assertEquals("true", post("setupavailable", Map.of()).body());
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        assertEquals(RECOVERY_CODES, post("enable", Map.of("code", app.nextCode())).body());
        assertLoggedIn(email);
        assertEquals("true", post("disable", Map.of("code", app.nextCode())).body());
        assertLoggedIn(email);
    }

    @Test
    void passwordLoginOfUserWhoMustHaveMfaOffersSetupOnlyWhenAllowed() {
        var email = createUser();
        login(LOGIN, email, Change.REQUIRE_MFA);
        newBrowser();
        assertEquals(SEND_FAILURE, passwordLogin(email));
        assertEquals(WAITS_FOR_SETUP, pending());
        newBrowser();
        post("forbidsetup", Map.of("email", email));
        assertEquals(SEND_FAILURE, passwordLogin(email));
        assertEquals(WAITS_FOR_NOTHING, pending());
        assertEquals(NONE, post("setup", Map.of()).body());
        assertNotLoggedIn();
    }

    @Test
    void waitingSetupEndsWhenNoLongerAllowed() {
        var email = createUser();
        login(LOGIN, email, Change.REQUIRE_MFA);
        newBrowser();
        passwordLogin(email);
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        post("forbidsetup", Map.of("email", email));
        assertEquals("0", post("enable", Map.of("code", app.nextCode())).body());
        assertEquals(WAITS_FOR_NOTHING, pending());
        assertNotLoggedIn();
    }

    @Test
    void passwordLoginOfUserWithMfaAsksForCodeAlsoWhenSetupIsNotAllowed() {
        var email = createUser();
        login(LOGIN, email, Change.HAVE_MFA);
        post("forbidsetup", Map.of("email", email));
        newBrowser();
        assertEquals(SEND_FAILURE, passwordLogin(email));
        assertEquals(WAITS_FOR_CODE, pending());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private void assertRefused(Change change) {
        assertEquals(SEND_FAILURE, login(LOGIN, createUser(), change).body());
        assertEquals(WAITS_FOR_NOTHING, pending());
        assertNotLoggedIn();
        assertEquals(REFUSED, login(LOGIN_AND_REDIRECT, createUser(), change).body());
    }

    private void assertLoggedIn(String email) {
        assertEquals(LANDING_PAGE + " " + email, get(LANDING_PAGE).body());
    }

    private void assertNotLoggedIn() {
        assertEquals(LOGIN_PAGE, redirectPath(get(LANDING_PAGE)));
    }

    private String createUser() {
        var email = "user" + users.incrementAndGet() + "@example.com";
        post("create", Map.of("email", email));
        return email;
    }

    private String pending() {
        return post("pending", Map.of()).body();
    }

    private String passwordLogin(String email) {
        return post("passwordlogin", Map.of("email", email)).body();
    }

    private HttpResponse<String> loginAndRememberMe(String email, Change change) {
        return post(LOGIN, Map.of("email", email, "change", change.name(), "rememberMe", "true"));
    }

    private HttpResponse<String> login(String path, String email, Change change) {
        return post(path, Map.of("email", email, "change", change.name()));
    }

}
