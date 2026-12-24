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
package org.omnifaces.security.test.emailverification;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.emailverification.TestUsers.ALICE;
import static org.omnifaces.security.test.emailverification.TestUsers.PASSWORD;

import java.util.Arrays;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.app.TokensServlet;

/**
 * Email verification: every login needs a verified email, and a link verifies it by a button without logging in.
 */
public class EmailVerificationIT extends OmniSecurityIT {

    private static final String VERIFY_PAGE = TestConfig.EMAIL_VERIFICATION_PAGE.substring(1);
    private static final String LOGIN_PAGE = "login.xhtml";
    private static final String RESEND_PAGE = "resend.xhtml";
    private static final String WHOAMI = "user/whoami";
    private static final String TOKENS = "tokens";
    private static final String VERIFIED = "verified?email=";
    private static final String SENT_MESSAGE = "When the email is registered and not verified yet, a verification link is on its way.";
    private static final String VERIFIED_MESSAGE = "Your email is verified.";
    private static final String NOT_VERIFIED_MESSAGE = "Your email is not verified yet.";
    private static final String LOGIN_FAILED_MESSAGE = "Login failed.";
    private static final String USED = "used or expired";
    private static final AtomicInteger USERS = new AtomicInteger();

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(EmailVerificationIT.class);
    }

    @Test
    void signUpMailsLinkToEmailVerificationPageOnBaseURL() {
        var link = awaitMail(signUp());
        assertTrue(link.startsWith(TestConfig.BASE_URL + TestConfig.EMAIL_VERIFICATION_PAGE + "?" + TOKEN_PARAMETER), link);
    }

    @Test
    void signUpStoresUserWhoLogsInAfterVerification() {
        var email = "signup" + USERS.incrementAndGet() + "@example.com";
        assertEquals("true", signUpByMethod(" " + email.toUpperCase(Locale.ROOT) + " ", PASSWORD));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email, PASSWORD));
        assertEquals("true", verifyEmail(tokenOf(awaitMail(email))));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email, PASSWORD));
    }

    @Test
    void signUpWithEmailInUseMailsPasswordResetLinkAndKeepsPassword() {
        var email = signUp(true);
        assertEquals("", awaitNoMail(email));
        assertEquals("true", signUpByMethod(email, "another"));
        var token = tokenOf(awaitMail(email));
        assertEquals("false", verifyEmail(token));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email, "another"));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email, PASSWORD));
    }

    @Test
    void signUpOfEmailWhichAnotherRequestStoresMeanwhileMailsPasswordResetLink() {
        var email = "signup" + USERS.incrementAndGet() + "@example.com";
        assertEquals("true", post("signuprace", Map.of("email", email, "password", PASSWORD)).body());
        assertEquals("true", post("reset", Map.of("token", tokenOf(awaitMail(email)), "password", "another")).body());
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email, "another"));
    }

    @Test
    void signUpWithEmailOfBlockedUserSucceedsWithoutMail() {
        var email = signUp(true);
        post("block", Map.of("email", email));
        assertEquals("true", signUpByMethod(email, "another"));
        assertEquals("", awaitNoMail(email));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email, "another"));
    }

    @Test
    void passwordLoginOfUnverifiedEmailFails() {
        var email = signUp();
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), login(email, PASSWORD));
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void passwordLoginOfUnverifiedEmailShowsNotVerifiedMessageOnlyWithMatchingPassword() {
        var email = signUp();
        var body = submit(LOGIN_PAGE, Map.of("email", email, "password", PASSWORD), "login").body();
        assertTrue(body.contains(NOT_VERIFIED_MESSAGE), body);
        assertFalse(body.contains(LOGIN_FAILED_MESSAGE), body);

        body = submit(LOGIN_PAGE, Map.of("email", email, "password", "wrong"), "login").body();
        assertTrue(body.contains(LOGIN_FAILED_MESSAGE), body);
        assertFalse(body.contains(NOT_VERIFIED_MESSAGE), body);
    }

    @Test
    void verifiedEmailLogsInByPassword() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(ALICE, PASSWORD));
    }

    @Test
    void verifiedEmailGetsNoLink() {
        assertEquals("", createLink(ALICE));
    }

    @Test
    void unknownEmailGetsNoLink() {
        assertEquals("", createLink("nobody@example.com"));
    }

    @Test
    void verifyEmailVerifiesOnceWithoutLogin() {
        var email = signUp();
        var token = tokenOf(awaitMail(email));
        assertEquals("true", verifyEmail(token));
        assertEquals("true", verified(email));
        assertEquals(302, get(WHOAMI).statusCode());
        assertEquals("false", verifyEmail(token));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(email, PASSWORD));
    }

    @Test
    void expiredTokenFails() {
        var email = signUp();
        var token = tokenOf(awaitMail(email));
        post(TOKENS, Map.of());
        assertEquals("false", verifyEmail(token));
        assertEquals("false", verified(email));
    }

    @Test
    void newLinkReplacesOldOne() {
        var email = signUp();
        var oldToken = tokenOf(awaitMail(email));
        var newToken = tokenOf(createLink(email));
        assertEquals("false", verifyEmail(oldToken));
        assertEquals("true", verifyEmail(newToken));
    }

    @Test
    void verificationTokenDoesNotLogInAndMagicLinkTokenDoesNotVerify() {
        var email = signUp();
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(tokenOf(awaitMail(email))));
        assertEquals("false", verifyEmail(tokenOf(createMagicLink(ALICE))));
        assertEquals("false", verified(email));
    }

    @Test
    void unverifiedEmailGetsNoMagicLink() {
        assertEquals("", createMagicLink(signUp()));
    }

    @Test
    void magicLinkLoginFailsWhenEmailIsNoLongerVerified() {
        var email = signUp(true);
        var token = tokenOf(createMagicLink(email));
        post("unverify", Map.of("email", email));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(token));
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void rememberMeLoginFailsWhenEmailIsNoLongerVerified() {
        var email = signUp(true);
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", "true")).body());
        expireSession();
        assertEquals(email, get(WHOAMI).body());
        post("unverify", Map.of("email", email));
        expireSession();
        var token = cookies().get(REMEMBER_ME_COOKIE);
        assertEquals(302, get(WHOAMI).statusCode());
        var hashes = Arrays.asList(get(TOKENS + "?" + TokensServlet.HASHES).body().split(","));
        assertFalse(hashes.contains(sha256(token)), hashes::toString);
    }

    @Test
    void verificationPageDoesNotVerifyByItselfAndShowsWhoseEmail() {
        var email = signUp();
        var response = get(VERIFY_PAGE + "?" + TOKEN_PARAMETER + tokenOf(awaitMail(email)));
        assertMagicLinkHeaders(response);
        assertTrue(response.body().contains("Verify the email " + email + "?"), response.body());
        assertEquals("false", verified(email));
    }

    @Test
    void buttonOnVerificationPageVerifiesAndRedirectsToLoginPageWithMessage() {
        var email = signUp();
        var page = VERIFY_PAGE + "?" + TOKEN_PARAMETER + tokenOf(awaitMail(email));
        var response = submit(page, Map.of(), "verify");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals("/" + LOGIN_PAGE, redirectPath(response));
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(VERIFIED_MESSAGE), body);
        assertEquals("true", verified(email));
        assertEquals(302, get(WHOAMI).statusCode());
        body = get(page).body();
        assertTrue(body.contains(USED), body);
    }

    @Test
    void ajaxButtonOnVerificationPageVerifiesAndRedirectsToLoginPageWithMessage() {
        var email = signUp();
        var page = VERIFY_PAGE + "?" + TOKEN_PARAMETER + tokenOf(awaitMail(email));
        assertPartialRedirect(submitAjax(page, Map.of(), "verifyAjax", "link messages"), "/" + LOGIN_PAGE);
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(VERIFIED_MESSAGE), body);
        assertEquals("true", verified(email));
    }

    @Test
    void ajaxButtonTellsLinkUsedBetweenRenderAndClick() {
        var token = tokenOf(awaitMail(signUp()));
        var page = VERIFY_PAGE + "?" + TOKEN_PARAMETER + token;
        var parameters = ajaxParameters(page, Map.of(), "verifyAjax", "link messages");
        var browser = browser();
        newBrowser();
        assertEquals("true", verifyEmail(token));
        switchTo(browser);
        var update = updateOf(postAjax(page, parameters), "link");
        assertTrue(update.contains(USED), update);
        assertFalse(update.contains("<form"), update);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void sendEmailVerificationByAjaxShowsMessage() {
        var update = updateOf(submitAjax(RESEND_PAGE, Map.of("email", "nobody@example.com"), "sendAjax", "messages"), "messages");
        assertTrue(update.contains(SENT_MESSAGE), update);
    }

    @Test
    void verificationLinkStopsWorkingWhenEmailChanges() {
        var email = signUp();
        var token = tokenOf(awaitMail(email));
        post("changeemail", Map.of("email", email, "newEmail", "changed-" + email));
        assertEquals("false", verifyEmail(token));
        assertEquals("false", verified("changed-" + email));
    }

    @Test
    void magicLinkStopsWorkingWhenEmailChanges() {
        var email = signUp(true);
        var token = tokenOf(createMagicLink(email));
        post("changeemail", Map.of("email", email, "newEmail", "changed-" + email));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(token));
    }

    @Test
    void buttonOnVerificationPageKeepsLoggedInCallerAndRedirectsToLandingPage() {
        var email = signUp();
        var page = VERIFY_PAGE + "?" + TOKEN_PARAMETER + tokenOf(awaitMail(email));
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(ALICE, PASSWORD));
        var response = submit(page, Map.of(), "verify");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(response));
        assertEquals(ALICE, get(WHOAMI).body());
        assertEquals("true", verified(email));
    }

    @Test
    void linkUsedBetweenRenderAndClickShowsUsed() {
        var email = signUp();
        var token = tokenOf(awaitMail(email));
        var page = VERIFY_PAGE + "?" + TOKEN_PARAMETER + token;
        var parameters = formParameters(page, Map.of(), "verify");
        assertEquals("true", verifyEmail(token));
        var response = post(page, parameters);
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains(USED), response.body());
        assertFalse(response.body().contains(VERIFIED_MESSAGE), response.body());
    }

    @Test
    void sendEmailVerificationMailsLinkAndShowsSameMessageForUnknownEmail() {
        var email = signUp();
        awaitMail(email);
        var body = submit(RESEND_PAGE, Map.of("email", email.toUpperCase()), "send").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
        assertEquals("true", verifyEmail(tokenOf(awaitMail(email))));
        body = submit(RESEND_PAGE, Map.of("email", "nobody@example.com"), "send").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
    }

    @Test
    void sendEmailVerificationMailsNothingToVerifiedEmailAndShowsSameMessage() {
        var email = signUp(true);
        var body = submit(RESEND_PAGE, Map.of("email", email), "send").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
        assertEquals("", awaitNoMail(email));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Signs up a new user with an unverified email, which gets a verification link by mail, and returns its email.
     */
    private String signUp() {
        return signUp(false);
    }

    /**
     * Signs up a new user, with a verified email or not, and returns its email. A user whose email is not verified gets a verification link by mail.
     */
    private String signUp(boolean verified) {
        var email = "user" + USERS.incrementAndGet() + "@example.com";
        post("signup", Map.of("email", email, "verified", String.valueOf(verified)));
        return email;
    }

    private String signUpByMethod(String email, String password) {
        return post("signupbymethod", Map.of("email", email, "password", password)).body();
    }

    private String createMagicLink(String email) {
        return post("magiclink", Map.of("email", email)).body();
    }

    private String createLink(String email) {
        return post("verificationlink", Map.of("email", email)).body();
    }

    private String verifyEmail(String token) {
        return post("verifyemail", Map.of("token", token)).body();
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
