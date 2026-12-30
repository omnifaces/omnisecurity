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
package org.omnifaces.security.test.passwordreset;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.passwordreset.TestUsers.ALICE;
import static org.omnifaces.security.test.passwordreset.TestUsers.PASSWORD;

import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.PasswordRules;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * Password reset: a link sets a new password once, verifies the email, and forgets the remember me logins and the magic links of the user. It logs in only when
 * configured, as does an email verification link.
 */
public class PasswordResetIT extends OmniSecurityIT {

    private static final String NEW_PASSWORD = "new secret";
    private static final String RESET_PAGE = TestConfig.PASSWORD_RESET_PAGE.substring(1);
    private static final String VERIFY_PAGE = TestConfig.EMAIL_VERIFICATION_PAGE.substring(1);
    private static final String LOGIN_PAGE = "login.xhtml";
    private static final String FORGOT_PAGE = "forgot.xhtml";
    private static final String WHOAMI = "user/whoami";
    private static final String SAVED_PAGE = "user/saved";
    private static final String STORE_FAILURE = "IllegalStateException: " + FailingUserService.FAILURE + " (wrapped false)";
    private static final String TOKENS = "tokens";
    private static final String STRONG_PASSWORD = "correct horse battery staple";
    private static final String VERIFIED = "verified?email=";
    private static final String SENT_MESSAGE = "When the email is registered, a password reset link is on its way.";
    private static final String RESET_MESSAGE = "Your password is reset.";
    private static final String VERIFIED_MESSAGE = "Your email is verified.";
    private static final String USED = "used or expired";
    private static final String SUCCESS = AuthenticationStatus.SUCCESS.name();
    private static final String SEND_FAILURE = AuthenticationStatus.SEND_FAILURE.name();
    private static final AtomicInteger USERS = new AtomicInteger();

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(PasswordResetIT.class);
    }

    @BeforeEach
    void linksDoNotLogInAndStoreWorks() {
        linkLogin(false, false);
        post("failstore", Map.of("failing", "false"));
    }

    @Test
    void userGetsNoticeOfReset() {
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        assertEquals("true", reset(token, NEW_PASSWORD));
        assertEquals("false", reset(token, NEW_PASSWORD));
        assertEquals(SecurityLoginChange.PASSWORD_RESET.name(), awaitNotices(email));
    }

    @Test
    void userWithoutCredentialsCannotLogInUntilPasswordIsReset() {
        var email = signUp(true);
        post("deletecredentials", Map.of("email", email));
        assertEquals(SEND_FAILURE, post("login", Map.of("email", email, "password", PASSWORD)).body());
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        assertEquals("true", post("reset", Map.of("token", token, "password", NEW_PASSWORD)).body());
        assertEquals(SUCCESS, post("login", Map.of("email", email, "password", NEW_PASSWORD)).body());
    }

    @Test
    void sendPasswordResetMailsLinkToResetPageAndShowsSameMessageForUnknownEmail() {
        var email = signUp(true);
        var body = submit(FORGOT_PAGE, Map.of("email", email.toUpperCase()), "send").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
        var link = awaitMail(email);
        assertTrue(link.startsWith(TestConfig.BASE_URL + TestConfig.PASSWORD_RESET_PAGE + "?" + TOKEN_PARAMETER), link);
        body = submit(FORGOT_PAGE, Map.of("email", "nobody@example.com"), "send").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
    }

    @Test
    void sendPasswordResetMailsAlsoUnverifiedEmail() {
        var email = signUp(false);
        submit(FORGOT_PAGE, Map.of("email", email), "send");
        assertTrue(awaitMail(email).contains(TOKEN_PARAMETER));
    }

    @Test
    void unknownEmailGetsNoLink() {
        assertEquals("", createLink(LinkKind.PASSWORD_RESET, "nobody@example.com"));
    }

    @Test
    void resetPasswordByRestRefusesEmailOfUser() {
        var email = signUp(true);
        var path = "api/reset-password?token=" + tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        assertEquals(400, post(path, Map.of("password", email)).statusCode());
        assertEquals(204, post(path, Map.of("password", STRONG_PASSWORD)).statusCode());
        assertEquals(SUCCESS, login(email, STRONG_PASSWORD));
    }

    @Test
    void resetPasswordSetsNewPasswordOnceWithoutLogin() {
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        assertEquals("true", reset(token, NEW_PASSWORD));
        assertEquals(302, get(WHOAMI).statusCode());
        assertEquals("false", reset(token, "other"));
        assertEquals(SEND_FAILURE, login(email, PASSWORD));
        assertEquals(SUCCESS, login(email, NEW_PASSWORD));
    }

    @Test
    void resetPasswordVerifiesUnverifiedEmail() {
        var email = signUp(false);
        assertEquals(SEND_FAILURE, login(email, PASSWORD));
        assertEquals("true", reset(tokenOf(createLink(LinkKind.PASSWORD_RESET, email)), NEW_PASSWORD));
        assertEquals("true", verified(email));
        assertEquals(SUCCESS, login(email, NEW_PASSWORD));
    }

    @Test
    void resetPasswordForgetsRememberMe() {
        var email = signUp(true);
        assertEquals(SUCCESS, post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", "true")).body());
        expireSession();
        assertEquals(email, get(WHOAMI).body());
        assertEquals("true", reset(tokenOf(createLink(LinkKind.PASSWORD_RESET, email)), NEW_PASSWORD));
        expireSession();
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void resetPasswordForgetsMagicLinks() {
        var email = signUp(true);
        var magicToken = tokenOf(createLink(LinkKind.MAGIC_LINK, email));
        assertEquals("true", reset(tokenOf(createLink(LinkKind.PASSWORD_RESET, email)), NEW_PASSWORD));
        assertEquals(SEND_FAILURE, status(magicToken));
    }

    @Test
    void emptyOrTooLongPasswordIsRefusedAndKeepsLinkUsable() {
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        assertEquals(AccountServlet.REFUSED, reset(token, ""));
        assertEquals(AccountServlet.REFUSED, reset(token, "x".repeat(PasswordRules.MAX_CHARS + 1)));
        assertEquals(SUCCESS, login(email, PASSWORD));
        assertEquals("true", reset(token, NEW_PASSWORD));
    }

    @Test
    void expiredTokenFails() {
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        post(TOKENS, Map.of());
        assertEquals("false", reset(token, NEW_PASSWORD));
        assertEquals(SUCCESS, login(email, PASSWORD));
    }

    @Test
    void newLinkReplacesOldOne() {
        var email = signUp(true);
        var oldToken = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        var newToken = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        assertEquals("false", reset(oldToken, NEW_PASSWORD));
        assertEquals("true", reset(newToken, NEW_PASSWORD));
    }

    @Test
    void resetTokenDoesNotLogInAndMagicLinkTokenDoesNotReset() {
        var email = signUp(true);
        assertEquals(SEND_FAILURE, status(tokenOf(createLink(LinkKind.PASSWORD_RESET, email))));
        assertEquals("false", reset(tokenOf(createLink(LinkKind.MAGIC_LINK, email)), NEW_PASSWORD));
        assertEquals(SUCCESS, login(email, PASSWORD));
    }

    @Test
    void resetLinkStopsWorkingWhenEmailChanges() {
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        post("changeemail", Map.of("email", email, "newEmail", "changed-" + email));
        assertEquals("false", reset(token, NEW_PASSWORD));
        assertEquals(SUCCESS, login("changed-" + email, PASSWORD));
    }

    @Test
    void resetPageDoesNotResetByItselfAndShowsWhosePassword() {
        var email = signUp(true);
        var response = get(RESET_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.PASSWORD_RESET, email)));
        assertMagicLinkHeaders(response);
        assertTrue(response.body().contains("Set a new password for " + email + "."), response.body());
        assertEquals(SUCCESS, login(email, PASSWORD));
    }

    @Test
    void buttonOnResetPageResetsAndRedirectsToLoginPageWithMessage() {
        var email = signUp(true);
        var page = RESET_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        var response = submit(page, Map.of("password", NEW_PASSWORD), "reset");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals("/" + LOGIN_PAGE, redirectPath(response));
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(RESET_MESSAGE), body);
        assertEquals(302, get(WHOAMI).statusCode());
        body = get(page).body();
        assertTrue(body.contains(USED), body);
        assertEquals(SUCCESS, login(email, NEW_PASSWORD));
    }

    @Test
    void resetByCallerLoggedInAsUserLogsOutAndRedirectsToLoginPageWithMessage() {
        var email = signUp(true);
        assertEquals(SUCCESS, login(email, PASSWORD));
        var page = RESET_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        var response = submit(page, Map.of("password", NEW_PASSWORD), "reset");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals("/" + LOGIN_PAGE, redirectPath(response));
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(RESET_MESSAGE), body);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void ajaxButtonOnResetPageResetsAndRedirectsToLoginPageWithMessage() {
        var email = signUp(true);
        var page = RESET_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        assertPartialRedirect(submitAjax(page, Map.of("password", NEW_PASSWORD), "resetAjax", "link messages"), "/" + LOGIN_PAGE);
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(RESET_MESSAGE), body);
        assertEquals(SUCCESS, login(email, NEW_PASSWORD));
    }

    @Test
    void ajaxButtonTellsLinkUsedBetweenRenderAndClick() {
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, signUp(true)));
        var page = RESET_PAGE + "?" + TOKEN_PARAMETER + token;
        var parameters = ajaxParameters(page, Map.of("password", NEW_PASSWORD), "resetAjax", "link messages");
        var browser = browser();
        newBrowser();
        assertEquals("true", reset(token, "other"));
        switchTo(browser);
        var update = updateOf(postAjax(page, parameters), "link");
        assertTrue(update.contains(USED), update);
        assertFalse(update.contains("<form"), update);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void sendPasswordResetByAjaxShowsMessage() {
        var update = updateOf(submitAjax(FORGOT_PAGE, Map.of("email", "nobody@example.com"), "sendAjax", "messages"), "messages");
        assertTrue(update.contains(SENT_MESSAGE), update);
    }

    @Test
    void resetWithLoginLogsInAndRedirectsToLandingPage() {
        linkLogin(true, false);
        var email = signUp(false);
        var page = RESET_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        var response = submit(page, Map.of("password", NEW_PASSWORD), "reset");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(response));
        assertEquals(email, get(WHOAMI).body());
        assertEquals("true", verified(email));
    }

    @Test
    void resetWithLoginReplacesLoggedInCaller() {
        linkLogin(true, false);
        var email = signUp(true);
        assertEquals(SUCCESS, login(ALICE, PASSWORD));
        assertEquals("true", reset(tokenOf(createLink(LinkKind.PASSWORD_RESET, email)), NEW_PASSWORD));
        assertEquals(email, get(WHOAMI).body());
    }

    @Test
    void resetWithLoginRedirectsToPageWhichNeededLogin() {
        linkLogin(true, false);
        var email = signUp(true);
        assertEquals(302, get(SAVED_PAGE).statusCode());
        var page = RESET_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        var response = submit(page, Map.of("password", NEW_PASSWORD), "reset");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals("/" + SAVED_PAGE, redirectPath(response));
    }

    @Test
    void revokedLinksAndRememberMeOfUserNoLongerWork() {
        var email = signUp(true);
        post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", "true"));
        var resetToken = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        var magicToken = tokenOf(createLink(LinkKind.MAGIC_LINK, email));
        var unverified = signUp(false);
        var verificationToken = tokenOf(createLink(LinkKind.EMAIL_VERIFICATION, unverified));
        post("revoke", Map.of("email", email));
        post("revoke", Map.of("email", unverified));
        assertEquals(email, get(WHOAMI).body());
        expireSession();
        assertEquals(302, get(WHOAMI).statusCode());
        assertEquals("false", reset(resetToken, NEW_PASSWORD));
        assertNotEquals(SUCCESS, post("status", Map.of("token", magicToken)).body());
        assertEquals("false", post("verifyemail", Map.of("token", verificationToken)).body());
        assertEquals("false", verified(unverified));
        assertEquals(SUCCESS, login(email, PASSWORD));
    }

    @Test
    void failingStoreLeavesLinkUsable() {
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        post("failstore", Map.of("failing", "true"));
        assertEquals(STORE_FAILURE, reset(token, NEW_PASSWORD));
        post("failstore", Map.of("failing", "false"));
        assertEquals("true", reset(token, NEW_PASSWORD));
        assertEquals(SUCCESS, login(email, NEW_PASSWORD));
    }

    @Test
    void failingCommitLeavesLinkUsable() {
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        post("failstore", Map.of("uncommittable", "true"));
        assertNotEquals("true", reset(token, NEW_PASSWORD));
        post("failstore", Map.of("uncommittable", "false"));
        assertEquals("true", reset(token, NEW_PASSWORD));
        assertEquals(SUCCESS, login(email, NEW_PASSWORD));
    }

    /**
     * The store runs inside the mechanism here: whether its exception reaches the caller depends on the server, but the link stays usable everywhere.
     */
    @Test
    void failingStoreWithLoginLeavesLinkUsable() {
        linkLogin(true, false);
        var email = signUp(true);
        var token = tokenOf(createLink(LinkKind.PASSWORD_RESET, email));
        post("failstore", Map.of("failing", "true"));
        assertNotEquals("true", reset(token, NEW_PASSWORD));
        assertEquals(302, get(WHOAMI).statusCode());
        post("failstore", Map.of("failing", "false"));
        assertEquals("true", reset(token, NEW_PASSWORD));
        assertEquals(email, get(WHOAMI).body());
    }

    @Test
    void invalidTokenWithLoginKeepsLoggedInCaller() {
        linkLogin(true, false);
        assertEquals(SUCCESS, login(ALICE, PASSWORD));
        assertEquals("false", reset("invalid", NEW_PASSWORD));
        assertEquals(ALICE, get(WHOAMI).body());
    }

    @Test
    void verifyEmailWithLoginLogsInAndRedirectsToLandingPage() {
        linkLogin(false, true);
        var email = signUp(false);
        var page = VERIFY_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.EMAIL_VERIFICATION, email));
        var response = submit(page, Map.of(), "verify");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(response));
        assertEquals(email, get(WHOAMI).body());
        assertEquals("true", verified(email));
    }

    @Test
    void verifyEmailWithoutLoginShowsMessageOnLoginPage() {
        var email = signUp(false);
        var page = VERIFY_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(LinkKind.EMAIL_VERIFICATION, email));
        assertEquals("/" + LOGIN_PAGE, redirectPath(submit(page, Map.of(), "verify")));
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(VERIFIED_MESSAGE), body);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Signs up a new user, with a verified email or not, without mail, and returns its email.
     */
    private String signUp(boolean verified) {
        var email = "user" + USERS.incrementAndGet() + "@example.com";
        post("signup", Map.of("email", email, "verified", String.valueOf(verified)));
        return email;
    }

    private void linkLogin(boolean passwordReset, boolean emailVerification) {
        post("linklogin", Map.of("passwordReset", String.valueOf(passwordReset), "emailVerification", String.valueOf(emailVerification)));
    }

    private String createLink(LinkKind kind, String email) {
        return post("link", Map.of("kind", kind.name(), "email", email)).body();
    }

    private String reset(String token, String password) {
        return post("reset", Map.of("token", token, "password", password)).body();
    }

    private String verified(String email) {
        return get(VERIFIED + email).body();
    }

    private String status(String token) {
        return post("status", Map.of("token", token)).body();
    }

    private String login(String email, String password) {
        return post("login", Map.of("email", email, "password", password)).body();
    }

}
