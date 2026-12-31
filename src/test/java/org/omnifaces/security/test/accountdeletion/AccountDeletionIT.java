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
package org.omnifaces.security.test.accountdeletion;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.accountdeletion.AccountServlet.PASSWORD;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.mfa.AuthenticatorApp;

/**
 * Account deletion: a logged-in user asks for a link by its password, and by a code when it has MFA on, and the link deletes the account once, only while that
 * user is logged in. Every login of the user ends with it.
 */
public class AccountDeletionIT extends OmniSecurityIT {

    private static final String DELETION_PAGE = TestConfig.ACCOUNT_DELETION_PAGE.substring(1) + "?" + TOKEN_PARAMETER;
    private static final String REQUEST_PAGE = "user/request.xhtml";
    private static final String LOGIN_PAGE = "/login.xhtml";
    private static final String WHOAMI = "user/whoami";
    private static final String TRUE = "true";
    private static final String FALSE = "false";
    private static final String SENT_MESSAGE = "A link which confirms the deletion of your account is on its way.";
    private static final String DELETED_MESSAGE = "Your account is deleted.";
    private static final String FAILED_MESSAGE = "Your account is not deleted.";
    private static final String WRONG_PASSWORD_MESSAGE = "The current password is wrong.";
    private static final String WRONG_CODE_MESSAGE = "The code is wrong or expired.";
    private static final String TOO_SOON_MESSAGE = "You changed your email recently.";
    private static final String USED = "used or expired";
    private static final AtomicInteger USERS = new AtomicInteger();

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(AccountDeletionIT.class);
    }

    @Test
    void linkDeletesAccountAndEndsEveryLogin() {
        var email = createAndLogIn();
        var other = browser();
        newBrowser();
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email));
        var token = requestToken(email);
        assertEquals(TRUE, deletable(token));
        assertEquals(TRUE, exists(email));
        assertEquals(TRUE, delete(token));
        assertEquals(FALSE, exists(email));
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
        assertEquals(FALSE, delete(token));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email));
        switchTo(other);
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
        expireSession();
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
    }

    @Test
    void everyLoginEndsWhenStoreOnlyMarksUserAsDeleted() {
        var email = createAndLogIn();
        post("keep", Map.of("email", email));
        var other = browser();
        newBrowser();
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email));
        assertEquals(TRUE, delete(requestToken(email)));
        assertEquals(FALSE, exists(email));
        assertEquals(TRUE, post("inuse", Map.of("email", email)).body());
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email));
        switchTo(other);
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
        expireSession();
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
    }

    @Test
    void emailIsFreeAfterDeletion() {
        var email = createAndLogIn();
        assertEquals(TRUE, delete(requestToken(email)));
        create(email);
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email));
        assertEquals(email, get(WHOAMI).body());
    }

    @Test
    void wrongPasswordMailsNothing() {
        var email = createAndLogIn();
        assertEquals(FALSE, request("wrong"));
        assertEquals("", awaitNoMail(email));
    }

    @Test
    void userWithoutPasswordNeedsOnlyLink() {
        var email = newEmail();
        post("create", Map.of("email", email));
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("loginverified", Map.of("email", email)).body());
        assertEquals(TRUE, request(""));
        assertEquals(TRUE, delete(tokenOf(awaitMail(email))));
        assertEquals(FALSE, exists(email));
    }

    @Test
    void userWithMfaNeedsCodeAsWell() {
        var email = createAndLogIn();
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        assertEquals(TRUE, post("enable", Map.of("password", PASSWORD, "code", app.nextCode())).body());
        assertEquals(FALSE, request(PASSWORD));
        assertEquals("false error: " + WRONG_CODE_MESSAGE, postForMessage("request", Map.of("password", PASSWORD, "code", "000000")));
        assertEquals("", awaitNoMail(email));
        assertEquals(TRUE, post("request", Map.of("password", PASSWORD, "code", app.nextCode())).body());
        assertEquals(TRUE, delete(tokenOf(awaitMail(email))));
        assertEquals(FALSE, exists(email));
    }

    @Test
    void linkWorksOnlyForItsLoggedInUser() {
        var email = createAndLogIn();
        var token = requestToken(email);
        var owner = browser();
        newBrowser();
        assertEquals(FALSE, deletable(token));
        assertEquals(FALSE, delete(token));
        createAndLogIn();
        assertEquals(FALSE, deletable(token));
        assertEquals(FALSE, delete(token));
        switchTo(owner);
        assertEquals(TRUE, delete(token));
    }

    @Test
    void linkUsedTwiceAtTheSameTimeWorksOnce() {
        var token = requestToken(createAndLogIn());
        var browser = browser();
        var deletions = Stream.generate(() -> CompletableFuture.supplyAsync(() -> postBy(browser, "delete", Map.of("token", token)))).limit(2).toList();
        assertEquals(List.of(FALSE, TRUE), deletions.stream().map(CompletableFuture::join).sorted().toList());
    }

    @Test
    void newLinkPasswordChangeAndRevokeEndLink() {
        var email = createAndLogIn();
        var first = requestToken(email);
        var second = requestToken(email);
        assertEquals(FALSE, delete(first));
        assertEquals(TRUE, post("changepassword", Map.of("password", PASSWORD, "newPassword", PASSWORD + "2")).body());
        assertEquals(FALSE, delete(second));
        assertEquals(TRUE, request(PASSWORD + "2"));
        var third = tokenOf(awaitMail(email));
        post("revoke", Map.of("email", email));
        assertEquals(FALSE, delete(third));
        assertEquals(TRUE, exists(email));
    }

    @Test
    void emailChangeEndsLinkAndDelaysNextOne() {
        var email = createAndLogIn();
        var token = requestToken(email);
        assertEquals(TRUE, post("requestemail", Map.of("password", PASSWORD, "email", "new-" + email)).body());
        assertEquals(TRUE, post("changeemail", Map.of("token", tokenOf(awaitMail("new-" + email)))).body());
        assertEquals(FALSE, delete(token));
        var tooSoon = postForMessage("request", Map.of("password", PASSWORD));
        assertTrue(tooSoon.startsWith("false error: " + TOO_SOON_MESSAGE), tooSoon);
        assertEquals("", awaitNoMail("new-" + email));
    }

    @Test
    void tooManyRequestsAreRefused() {
        createAndLogIn();

        for (var i = 0; i < 3; i++) {
            assertEquals(TRUE, request(PASSWORD));
        }

        assertEquals(FALSE, request(PASSWORD));
    }

    @Test
    void messageOfServletTellsOutcome() {
        var email = createAndLogIn();
        assertEquals("false error: " + WRONG_PASSWORD_MESSAGE, postForMessage("request", Map.of("password", "wrong")));
        assertEquals("true info: " + SENT_MESSAGE, postForMessage("request", Map.of("password", PASSWORD)));
        var failed = postForMessage("delete", Map.of("token", "unknown"));
        assertTrue(failed.startsWith("false error: " + FAILED_MESSAGE), failed);
        assertEquals("true info: " + DELETED_MESSAGE, postForMessage("delete", Map.of("token", tokenOf(awaitMail(email)))));
    }

    @Test
    void pagesDeleteAccountAndShowMessageOnLogoutPage() {
        var email = createAndLogIn();
        var body = submit(REQUEST_PAGE, Map.of("password", PASSWORD), "send").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
        var page = DELETION_PAGE + tokenOf(awaitMail(email));
        assertMagicLinkHeaders(get(page));
        assertEquals(TRUE, exists(email));
        var response = submit(page, Map.of(), "delete");
        assertEquals(TestConfig.LOGOUT_PAGE + "?email=" + email, redirectPath(response));
        assertEquals(FALSE, exists(email));
        body = get(TestConfig.LOGOUT_PAGE.substring(1)).body();
        assertTrue(body.contains(DELETED_MESSAGE), body);
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
    }

    @Test
    void ajaxButtonDeletesAccountAndRedirects() {
        var email = createAndLogIn();
        var response = submitAjax(DELETION_PAGE + requestToken(email), Map.of(), "deleteAjax", "link messages");
        assertPartialRedirect(response, TestConfig.LOGOUT_PAGE + "?email=" + email);
        assertEquals(FALSE, exists(email));
        var body = get(TestConfig.LOGOUT_PAGE.substring(1)).body();
        assertTrue(body.contains(DELETED_MESSAGE), body);
    }

    @Test
    void ajaxButtonTellsLinkEndedBetweenRenderAndClick() {
        var email = createAndLogIn();
        var page = DELETION_PAGE + requestToken(email);
        var parameters = ajaxParameters(page, Map.of(), "deleteAjax", "link messages");
        post("revoke", Map.of("email", email));
        var response = postAjax(page, parameters);
        assertTrue(updateOf(response, "link").contains(USED), response.body());
        assertFalse(updateOf(response, "link").contains("<form"), response.body());
        assertEquals(TRUE, exists(email));
    }

    @Test
    void linkReturnsAfterLoginOnAnotherDevice() {
        var email = createAndLogIn();
        var page = DELETION_PAGE + requestToken(email);
        newBrowser();
        assertEquals(LOGIN_PAGE, redirectPath(get(page)));
        assertEquals("/" + page, redirectPath(submit("login.xhtml", Map.of("email", email, "password", PASSWORD), "login")));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String newEmail() {
        return "user" + USERS.incrementAndGet() + "@example.com";
    }

    private void create(String email) {
        post("create", Map.of("email", email, "password", PASSWORD));
    }

    /**
     * Creates a new user, logs in with remember me, and returns its email.
     */
    private String createAndLogIn() {
        var email = newEmail();
        create(email);
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email));
        return email;
    }

    private String login(String email) {
        return post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", TRUE)).body();
    }

    private String exists(String email) {
        return post("exists", Map.of("email", email)).body();
    }

    private String request(String password) {
        return post("request", Map.of("password", password)).body();
    }

    private String requestToken(String email) {
        assertEquals(TRUE, request(PASSWORD));
        return tokenOf(awaitMail(email));
    }

    private String deletable(String token) {
        return post("deletable", Map.of("token", token)).body();
    }

    private String delete(String token) {
        return post("delete", Map.of("token", token)).body();
    }

}
