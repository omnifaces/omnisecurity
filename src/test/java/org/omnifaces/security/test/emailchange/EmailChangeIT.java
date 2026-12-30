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
package org.omnifaces.security.test.emailchange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.emailchange.AccountServlet.INVALID;
import static org.omnifaces.security.test.emailchange.AccountServlet.NONE;
import static org.omnifaces.security.test.emailchange.AccountServlet.PASSWORD;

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
 * Email change: a logged-in user changes the email by its password and a link to the new email, which only that user can use, once. The old email gets a link
 * which undoes it, and until that expires, the user cannot change the email again.
 */
public class EmailChangeIT extends OmniSecurityIT {

    private static final String CHANGE_PAGE = TestConfig.EMAIL_CHANGE_PAGE.substring(1) + "?" + TOKEN_PARAMETER;
    private static final String REQUEST_PAGE = "user/request.xhtml";
    private static final String ACCOUNT_PAGE = "user/account.xhtml";
    private static final String CODE_FIELD = "id=\"form:code\"";
    private static final String WHOAMI = "user/whoami";
    private static final String TRUE = "true";
    private static final String FALSE = "false";
    private static final String SENT_MESSAGE = "When the new email is not in use yet, a link which confirms it is on its way.";
    private static final String CHANGED_MESSAGE = "Your email is changed.";
    private static final String USED = "used or expired";
    private static final String FAILED_MESSAGE = "Your email is not changed.";
    private static final String WRONG_PASSWORD_MESSAGE = "The current password is wrong.";
    private static final String WRONG_CODE_MESSAGE = "The code is wrong or expired.";
    private static final String TOO_SOON_MESSAGE = "You changed your email recently.";
    private static final String UNDONE_MESSAGE = "Your old email is restored";
    private static final String NEW_PASSWORD = "correct horse battery staple";
    private static final String GUESSABLE_MESSAGE = "This password is too easy to guess.";
    private static final AtomicInteger USERS = new AtomicInteger();

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(EmailChangeIT.class);
    }

    @Test
    void linkChangesEmailOnceAndKeepsLoginAndRememberMe() {
        var email = createAndLogIn();
        var newEmail = "new-" + email;
        assertEquals(TRUE, request(PASSWORD, " " + newEmail.toUpperCase() + " "));
        var link = awaitMail(newEmail);
        assertTrue(link.startsWith(TestConfig.BASE_URL + TestConfig.EMAIL_CHANGE_PAGE + "?" + TOKEN_PARAMETER), link);
        assertEquals(email + " " + email, get(WHOAMI).body());
        assertEquals(newEmail, find(tokenOf(link)));
        assertEquals(TRUE, change(tokenOf(link)));
        assertEquals(email + " " + newEmail, get(WHOAMI).body());
        assertEquals(NONE, find(tokenOf(link)));
        assertEquals(FALSE, change(tokenOf(link)));
        expireSession();
        assertEquals(email + " " + newEmail, get(WHOAMI).body());
        newBrowser();
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(newEmail));
    }

    @Test
    void currentEmailGetsNoMailUntilLinkIsUsed() {
        var email = createAndLogIn();
        requestToken(email);
        assertEquals("", awaitNoMail(email));
    }

    @Test
    void wrongPasswordMailsNothing() {
        var email = createAndLogIn();
        assertEquals(FALSE, request("wrong", "new-" + email));
        assertEquals("", awaitNoMail("new-" + email));
        assertEquals("", awaitNoMail(email));
    }

    @Test
    void userWithoutPasswordIsRefused() {
        var email = newEmail();
        post("create", Map.of("email", email));
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("loginverified", Map.of("email", email)).body());
        assertEquals(FALSE, post("allowed", Map.of()).body());
        assertEquals(FALSE, request("", "new-" + email));
        assertEquals("", awaitNoMail("new-" + email));
    }

    @Test
    void malformedEmailIsInvalid() {
        createAndLogIn();
        assertEquals(INVALID, request(PASSWORD, "no email"));
        assertEquals(INVALID, request(PASSWORD, ""));
    }

    @Test
    void emailInUseGivesSameAnswerAndMailsNothing() {
        var other = createAndLogIn();
        newBrowser();
        var email = createAndLogIn();
        assertEquals(TRUE, request(PASSWORD, other));
        assertEquals("", awaitNoMail(other));
        assertEquals("", awaitNoMail(email));
    }

    @Test
    void emailWhichAnotherUserGotMeanwhileIsNotTaken() {
        var email = createAndLogIn();
        var token = requestToken(email);
        post("create", Map.of("email", "new-" + email, "password", PASSWORD));
        assertEquals(FALSE, change(token));
        assertEquals(email + " " + email, get(WHOAMI).body());
    }

    @Test
    void linkWorksOnlyForItsLoggedInUser() {
        var email = createAndLogIn();
        var token = requestToken(email);
        var owner = browser();
        newBrowser();
        assertEquals(NONE, find(token));
        assertEquals(FALSE, change(token));
        createAndLogIn();
        assertEquals(NONE, find(token));
        assertEquals(FALSE, change(token));
        switchTo(owner);
        assertEquals(TRUE, change(token));
    }

    @Test
    void linkHasRandomPartAndCheckOnly() {
        var token = requestToken(createAndLogIn());
        assertTrue(token.matches("[\\w-]{43}\\.[\\w-]{22}"), token);
    }

    @Test
    void newLinkReplacesOldOneAlsoWhenEmailIsInUse() {
        var other = createAndLogIn();
        newBrowser();
        var email = createAndLogIn();
        var token = requestToken(email);
        request(PASSWORD, other);
        assertEquals("", awaitNoMail(other));
        assertEquals(FALSE, change(token));
    }

    @Test
    void passwordChangeEndsLink() {
        var email = createAndLogIn();
        var token = requestToken(email);
        assertEquals(TRUE, post("changepassword", Map.of("password", PASSWORD, "newPassword", "another")).body());
        assertEquals(FALSE, change(token));
    }

    @Test
    void passwordResetEndsLink() {
        var email = createAndLogIn();
        var token = requestToken(email);
        post("sendreset", Map.of("email", email));
        assertEquals(TRUE, post("reset", Map.of("token", tokenOf(awaitMail(email)), "password", PASSWORD)).body());
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email));
        assertEquals(FALSE, change(token));
    }

    @Test
    void userWithMfaNeedsCodeAndKeepsMfa() {
        var email = createAndLogIn();
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        assertEquals(TRUE, post("enable", Map.of("password", PASSWORD, "code", app.nextCode())).body());
        assertEquals(FALSE, request(PASSWORD, "new-" + email));
        assertEquals(FALSE, request(PASSWORD, "new-" + email, "000000"));
        assertEquals("", awaitNoMail("new-" + email));
        var body = submit(REQUEST_PAGE, Map.of("password", PASSWORD, "newEmail", "new-" + email, "code", "000000"), "sendWithCode").body();
        assertTrue(body.contains(WRONG_CODE_MESSAGE), body);
        assertEquals(TRUE, request(PASSWORD, "new-" + email, app.nextCode()));
        assertEquals(TRUE, change(tokenOf(awaitMail("new-" + email))));
        assertEquals(email + " new-" + email, get(WHOAMI).body());
        assertEquals(TRUE, get("mfa").body());
    }

    @Test
    void linkUsedTwiceAtTheSameTimeWorksOnce() {
        var token = requestToken(createAndLogIn());
        var browser = browser();
        var changes = Stream.generate(() -> CompletableFuture.supplyAsync(() -> postBy(browser, "change", Map.of("token", token)))).limit(2).toList();
        assertEquals(List.of(FALSE, TRUE), changes.stream().map(CompletableFuture::join).sorted().toList());
    }

    @Test
    void revokeLoginsEndsLink() {
        var email = createAndLogIn();
        var token = requestToken(email);
        post("revoke", Map.of("email", email));
        assertEquals(FALSE, change(token));
    }

    @Test
    void linkReturnsAfterLoginOnAnotherDevice() {
        var email = createAndLogIn();
        var page = CHANGE_PAGE + requestToken(email);
        newBrowser();
        assertEquals("/login.xhtml", redirectPath(get(page)));
        assertEquals("/" + page, redirectPath(submit("login.xhtml", Map.of("email", email, "password", PASSWORD), "login")));
    }

    @Test
    void buttonOnPageChangesEmailAndShowsMessageAfterRedirect() {
        var email = createAndLogIn();
        var page = CHANGE_PAGE + requestToken(email);
        var response = get(page);
        assertMagicLinkHeaders(response);
        assertTrue(response.body().contains("Change your email to new-" + email + "?"), response.body());
        response = submit(page, Map.of(), "change");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals(TestConfig.LANDING_PAGE + "new-" + email, redirectPath(response));
        assertEquals(email + " new-" + email, get(WHOAMI).body());
        var body = get(REQUEST_PAGE).body();
        assertTrue(body.contains(CHANGED_MESSAGE), body);
    }

    @Test
    void buttonTellsLinkUsedBetweenRenderAndClick() {
        var email = createAndLogIn();
        var token = requestToken(email);
        var parameters = ajaxParameters(CHANGE_PAGE + token, Map.of(), "changeAjax", "link messages");
        assertEquals(TRUE, change(token));
        var update = updateOf(postAjax(CHANGE_PAGE + token, parameters), "link");
        assertTrue(update.contains(USED), update);
        assertFalse(update.contains("<form"), update);
    }

    @Test
    void buttonTellsFailureWhenAnotherUserGotEmailMeanwhile() {
        var email = createAndLogIn();
        var page = CHANGE_PAGE + requestToken(email);
        post("create", Map.of("email", "new-" + email, "password", PASSWORD));
        var update = updateOf(submitAjax(page, Map.of(), "changeAjax", "link messages"), "messages");
        assertTrue(update.contains(FAILED_MESSAGE), update);
    }

    @Test
    void requestPageShowsOutcome() {
        var email = createAndLogIn();
        var body = submit(REQUEST_PAGE, Map.of("password", "wrong", "newEmail", "new-" + email), "send").body();
        assertTrue(body.contains(WRONG_PASSWORD_MESSAGE), body);
        body = submit(REQUEST_PAGE, Map.of("password", PASSWORD, "newEmail", "new-" + email), "send").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
        assertEquals(TRUE, change(tokenOf(awaitMail("new-" + email))));
    }

    @Test
    void accountPageAsksCodeOnlyWithMfaAndHidesFormAfterChange() {
        var email = createAndLogIn();
        assertFalse(get(ACCOUNT_PAGE).body().contains(CODE_FIELD));
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        assertEquals(TRUE, post("enable", Map.of("password", PASSWORD, "code", app.nextCode())).body());
        assertTrue(get(ACCOUNT_PAGE).body().contains(CODE_FIELD));
        var fields = Map.of("password", PASSWORD, "newEmail", "new-" + email, "code", app.nextCode());
        var update = updateOf(submitAjax(ACCOUNT_PAGE, fields, "send", "messages"), "messages");
        assertTrue(update.contains(SENT_MESSAGE), update);
        assertEquals(TRUE, change(tokenOf(awaitMail("new-" + email))));
        assertFalse(get(ACCOUNT_PAGE).body().contains("<form"));
    }

    @Test
    void accountPageChangesEmailWithoutMfa() {
        var email = createAndLogIn();
        var update = updateOf(submitAjax(ACCOUNT_PAGE, Map.of("password", PASSWORD, "newEmail", "new-" + email), "send", "messages"), "messages");
        assertTrue(update.contains(SENT_MESSAGE), update);
        assertEquals(TRUE, change(tokenOf(awaitMail("new-" + email))));
    }

    @Test
    void tooManyRequestsAreRefused() {
        var email = createAndLogIn();

        for (var i = 0; i < 3; i++) {
            assertEquals(TRUE, request(PASSWORD, "new" + i + "-" + email));
        }

        assertEquals(FALSE, request(PASSWORD, "new3-" + email));
    }

    @Test
    void oldEmailUndoesChangeByNewPassword() {
        var email = createAndLogIn();
        var undoToken = changeAndTakeUndoToken(email);
        var thief = browser();
        newBrowser();
        assertEquals(email, post("findundo", Map.of("token", undoToken)).body());
        assertEquals(TRUE, undo(undoToken));
        assertEquals(TestMailer.UNDONE, awaitMail("new-" + email));
        assertEquals("", get("notices?email=new-" + email).body());
        assertEquals(NONE, post("findundo", Map.of("token", undoToken)).body());
        assertEquals(FALSE, undo(undoToken));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login("new-" + email));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email, NEW_PASSWORD));
        assertEquals(email + " " + email, get(WHOAMI).body());
        assertEquals(TRUE, post("allowed", Map.of()).body());
        switchTo(thief);
        assertEquals("/login.xhtml", redirectPath(get(WHOAMI)));
    }

    @Test
    void undoLogsOutItsUser() {
        var undoToken = changeAndTakeUndoToken(createAndLogIn());
        assertEquals(TRUE, undo(undoToken));
        assertEquals("/login.xhtml", redirectPath(get(WHOAMI)));
    }

    @Test
    void thiefCannotEndUndo() {
        var email = createAndLogIn();
        var undoToken = changeAndTakeUndoToken(email);
        var newEmail = "new-" + email;
        assertEquals(TRUE, post("changepassword", Map.of("password", PASSWORD, "newPassword", "another")).body());
        post("sendreset", Map.of("email", newEmail));
        assertEquals(TRUE, post("reset", Map.of("token", tokenOf(awaitMail(newEmail)), "password", PASSWORD)).body());
        post("revoke", Map.of("email", newEmail));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(newEmail));
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        assertEquals(TRUE, post("enable", Map.of("password", PASSWORD, "code", app.nextCode())).body());
        newBrowser();
        assertEquals(TRUE, post("signup", Map.of("email", email, "password", "of thief")).body());
        assertEquals("", awaitNoMail(email));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email, "of thief"));
        assertEquals(TRUE, undo(undoToken));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(newEmail));
    }

    @Test
    void nextChangeHasToWaitButNotBackToOldEmail() {
        var email = createAndLogIn();
        assertEquals(TRUE, post("allowed", Map.of()).body());
        var undoToken = changeAndTakeUndoToken(email);
        assertEquals(FALSE, post("allowed", Map.of()).body());
        assertEquals(FALSE, request(PASSWORD, "newer-" + email));
        var body = submit(REQUEST_PAGE, Map.of("password", PASSWORD, "newEmail", "newer-" + email), "send").body();
        assertTrue(body.contains(TOO_SOON_MESSAGE), body);
        assertTrue(body.contains("allowed: false"), body);
        assertEquals("", awaitNoMail("newer-" + email));
        assertEquals(TRUE, request(PASSWORD, email));
        assertEquals(TRUE, change(tokenOf(awaitMail(email))));
        assertEquals(TestMailer.NO_UNDO, awaitMail("new-" + email));
        assertEquals(email + " " + email, get(WHOAMI).body());
        assertEquals(FALSE, undo(undoToken));
        assertEquals(TRUE, post("allowed", Map.of()).body());
        assertEquals(TRUE, post("signup", Map.of("email", "new-" + email, "password", PASSWORD)).body());
        assertTrue(awaitMail("new-" + email).startsWith(TestConfig.BASE_URL));
    }

    @Test
    void messageOfServletTellsOutcomeOfLastAction() {
        var email = createAndLogIn();
        var newEmail = "new-" + email;
        assertEquals("false error: " + WRONG_PASSWORD_MESSAGE, postForMessage("request", Map.of("password", "wrong", "email", newEmail)));
        var sent = postForMessage("request", Map.of("password", PASSWORD, "email", newEmail));
        assertTrue(sent.startsWith("true info: "), sent);
        var failed = postForMessage("change", Map.of("token", "unknown"));
        assertTrue(failed.startsWith("false error: " + FAILED_MESSAGE), failed);
        var changed = postForMessage("change", Map.of("token", tokenOf(awaitMail(newEmail))));
        assertTrue(changed.startsWith("true info: " + CHANGED_MESSAGE), changed);
        var tooSoon = postForMessage("request", Map.of("password", PASSWORD, "email", "newer-" + email));
        assertTrue(tooSoon.startsWith("false error: " + TOO_SOON_MESSAGE), tooSoon);
        var undone = postForMessage("undo", Map.of("token", tokenOf(awaitMail(email)), "password", NEW_PASSWORD));
        assertTrue(undone.startsWith("true info: " + UNDONE_MESSAGE), undone);
    }

    @Test
    void anotherUserCannotTakeOldEmailUntilUndo() {
        var email = createAndLogIn();
        var undoToken = changeAndTakeUndoToken(email);
        newBrowser();
        var other = createAndLogIn();
        assertEquals(TRUE, request(PASSWORD, email));
        assertEquals("", awaitNoMail(email));
        assertEquals("", awaitNoMail(other));
        assertEquals(TRUE, undo(undoToken));
    }

    @Test
    void undoPageIsPublicRefusesOldEmailAsPasswordAndShowsMessageOnLoginPage() {
        var email = createAndLogIn();
        var page = TestConfig.EMAIL_CHANGE_UNDO_PAGE.substring(1) + "?" + TOKEN_PARAMETER + changeAndTakeUndoToken(email);
        newBrowser();
        var response = get(page);
        assertMagicLinkHeaders(response);
        assertTrue(response.body().contains("Change your email back to " + email + "?"), response.body());
        var refused = submit(page, Map.of("newPassword", email), "undo").body();
        assertTrue(refused.contains(GUESSABLE_MESSAGE), refused);
        response = submit(page, Map.of("newPassword", NEW_PASSWORD), "undo");
        assertEquals("/login.xhtml", redirectPath(response));
        var body = get("login.xhtml").body();
        assertTrue(body.contains(UNDONE_MESSAGE), body);
        assertTrue(get(page).body().contains(USED));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email, NEW_PASSWORD));
    }

    @Test
    void undoUsedTwiceAtTheSameTimeWorksOnce() {
        var undoToken = changeAndTakeUndoToken(createAndLogIn());
        newBrowser();
        var browser = browser();
        var undos = Stream
            .generate(() -> CompletableFuture.supplyAsync(() -> postBy(browser, "undo", Map.of("token", undoToken, "password", NEW_PASSWORD))))
            .limit(2)
            .toList();
        assertEquals(List.of(FALSE, TRUE), undos.stream().map(CompletableFuture::join).sorted().toList());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String newEmail() {
        return "user" + USERS.incrementAndGet() + "@example.com";
    }

    /**
     * Creates a new user, logs in with remember me, and returns its email.
     */
    private String createAndLogIn() {
        var email = newEmail();
        post("create", Map.of("email", email, "password", PASSWORD));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email));
        return email;
    }

    private String login(String email) {
        return login(email, PASSWORD);
    }

    private String login(String email, String password) {
        return post("login", Map.of("email", email, "password", password, "rememberMe", TRUE)).body();
    }

    private String request(String password, String newEmail, String code) {
        return post("request", Map.of("password", password, "email", newEmail, "code", code)).body();
    }

    private String request(String password, String newEmail) {
        return post("request", Map.of("password", password, "email", newEmail)).body();
    }

    /**
     * Requests a change of the given email to the same one with {@code new-} before it, and returns the token of the link.
     */
    private String requestToken(String email) {
        assertEquals(TRUE, request(PASSWORD, "new-" + email));
        return tokenOf(awaitMail("new-" + email));
    }

    private String find(String token) {
        return post("find", Map.of("token", token)).body();
    }

    private String change(String token) {
        return post("change", Map.of("token", token)).body();
    }

    /**
     * Changes the given email to the same one with {@code new-} before it, and returns the token of the link which undoes it.
     */
    private String changeAndTakeUndoToken(String email) {
        assertEquals(TRUE, change(requestToken(email)));
        var link = awaitMail(email);
        assertTrue(link.startsWith(TestConfig.BASE_URL + TestConfig.EMAIL_CHANGE_UNDO_PAGE + "?" + TOKEN_PARAMETER), link);
        return tokenOf(link);
    }

    private String undo(String token) {
        return post("undo", Map.of("token", token, "password", NEW_PASSWORD)).body();
    }

}
