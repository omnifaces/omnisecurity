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
package org.omnifaces.security.test.provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.provider.AccountServlet.NONE;
import static org.omnifaces.security.test.provider.AccountServlet.PASSWORD;
import static org.omnifaces.security.test.provider.TestConfig.CUSTOM;
import static org.omnifaces.security.test.provider.TestConfig.FINDER;
import static org.omnifaces.security.test.provider.TestConfig.GITHUB;
import static org.omnifaces.security.test.provider.TestConfig.UNVERIFIED;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.SecurityProviderStatus;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.ProviderMock;
import org.omnifaces.security.test.app.ExternalLoginService;
import org.omnifaces.security.test.emailverification.BlockingUserService;
import org.omnifaces.security.test.emailverification.MailboxServlet;
import org.omnifaces.security.test.emailverification.TestMailer;
import org.omnifaces.security.test.emailverification.WhoAmIServlet;
import org.omnifaces.security.test.mfa.AuthenticatorApp;

/**
 * Login by an OAuth 2.0 provider: the authorization, its callback, the user to whom the login belongs, sign-up, linking, and the second step.
 */
public class ProviderIT extends OmniSecurityIT {

    private static final String LOGIN_PAGE = "/login.xhtml";
    private static final String PASSWORD_FIELD = "form:password";
    private static final String ACCOUNT_PAGE = "/account.xhtml";
    private static final String MESSAGES = "messages";
    private static final String FALSE = "false";
    private static final String LOGIN_FAILED = "Login failed.";
    private static final String NOT_LINKED = "This login is not linked to an account yet.";
    private static final String VERIFICATION_SENT = "a verification link is on its way";
    private static final String LINKED = "The login is linked to your account.";
    private static final String SETUP_REFUSED = "You cannot log in this way. Use your other way to log in, such as a passkey.";
    private static final String LINK_FAILED = "The login could not be linked to your account.";
    private static final String UNLINKED = "The login is no longer linked to your account.";
    private static final String WRONG_PASSWORD = "The current password is wrong.";
    private static final int MAX_PENDING = 5;
    private static final int TOO_LARGE = 2 << 20;
    private static final int NESTED = 1_000_000;

    private ProviderMock mock;

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(ProviderIT.class)
            .addClasses(TestMailer.class, MailboxServlet.class, WhoAmIServlet.class, BlockingUserService.class);
    }

    @BeforeAll
    void startMock() {
        mock = new ProviderMock();
    }

    @AfterEach
    void resetMock() {
        mock.reset();
    }

    @AfterAll
    void stopMock() {
        mock.close();
    }

    @Test
    void userGetsNoticeOfNewAndRemovedLink() {
        var email = create();
        var subject = email();
        login(email);
        get(mock.logIn(location(link(UNVERIFIED, PASSWORD)), unverifiedClaims(subject, subject)));
        assertEquals(SecurityLoginChange.PROVIDER_LINKED.name(), awaitNotices(email));
        get(mock.logIn(location(link(UNVERIFIED, PASSWORD)), unverifiedClaims(subject, subject)));
        assertEquals(SecurityProviderStatus.LINKED.name(), status());
        post("unlink", Map.of("provider", UNVERIFIED));
        assertEquals(SecurityLoginChange.PROVIDER_UNLINKED.name(), awaitNotices(email));
        post("unlink", Map.of("provider", UNVERIFIED));
        link(UNVERIFIED, "wrong");
        get(mock.logIn(location(link(UNVERIFIED, PASSWORD)), unverifiedClaims(subject, subject)));
        assertEquals(SecurityLoginChange.PROVIDER_LINKED.name(), awaitNotices(email));
    }

    @Test
    void authorizationRequestHasStateAndChallenge() {
        var uri = URI.create(start(CUSTOM));
        var parameters = ProviderMock.parse(uri.getRawQuery());
        assertTrue(uri.toString().startsWith(ProviderMock.AUTHORIZATION_URL + "?"), uri::toString);
        assertEquals("code", parameters.get("response_type"));
        assertEquals(ProviderMock.CLIENT_ID, parameters.get("client_id"));
        assertEquals(TestConfig.BASE_URL + "/oauth/custom", parameters.get("redirect_uri"));
        assertEquals("openid email", parameters.get("scope"));
        assertEquals("S256", parameters.get("code_challenge_method"));
        assertEquals(43, parameters.get("code_challenge").length());
        assertEquals(43, parameters.get("state").length());
        assertFalse(parameters.containsKey("client_secret"), uri::toString);
    }

    @Test
    void knownProviderNeedsOnlyClientAndLetsUserPickAccount() {
        var uri = start(GITHUB);
        assertTrue(uri.startsWith("https://github.com/login/oauth/authorize?prompt=select_account&response_type=code&"), uri);
        assertEquals("read:user user:email", ProviderMock.parse(URI.create(uri).getRawQuery()).get("scope"));
    }

    @Test
    void loginReturnsToPageWhichNeededLoginAndChangesSessionId() {
        var email = signUp();
        newBrowser();
        assertEquals(LOGIN_PAGE, redirectPath(get("user/page?x=1")));
        var sessionId = cookies().get(SESSION_COOKIE);
        assertEquals("/user/page?x=1", redirectPath(logIn(CUSTOM, email, email)));
        assertNotEquals(sessionId, cookies().get(SESSION_COOKIE));
        assertLoggedIn(email);
        assertEquals(NONE, status());
    }

    @Test
    void uriOfLoginCanBeOpenedByScript() {
        var email = email();
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(mock.logIn(post("starturi", Map.of("provider", CUSTOM)).body(), claims(email, email, true)))));
        assertLoggedIn(email);
    }

    @Test
    void facesPageLogsIn() {
        var email = email();
        var authorizationURL = location(submit(LOGIN_PAGE, Map.of(), "provider"));
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(mock.logIn(authorizationURL, claims(email, email, true)))));
        assertLoggedIn(email);
    }

    @Test
    void facesPageLogsInByAjax() {
        var email = email();
        var authorizationURL = partialRedirect(submitAjax(LOGIN_PAGE, Map.of(), "providerAjax", MESSAGES));
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(mock.logIn(authorizationURL, claims(email, email, true)))));
        assertLoggedIn(email);
    }

    @Test
    void facesPageShowsOnceWhyLoginFailed() {
        assertEquals(LOGIN_PAGE, redirectPath(get(ProviderMock.callback(start(CUSTOM)) + "&error=access_denied")));
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(LOGIN_FAILED), body);
        assertFalse(get(LOGIN_PAGE).body().contains(LOGIN_FAILED));
    }

    @Test
    void callbackWorksOnlyOnceInSameSessionForSameProvider() {
        var email = email();
        var callback = mock.logIn(start(CUSTOM), claims(email, email, true));
        var browser = browser();
        newBrowser();
        assertFails(get(callback));
        switchTo(browser);
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(callback)));
        assertFails(get(callback));
        assertLoggedIn(email);

        assertFails(get(mock.logIn(start(CUSTOM), claims(email, email, true)).replace("oauth/custom", "oauth/unverified")));
        assertFails(get("oauth/custom?state=unknown&code=unknown"));
        assertFails(get("oauth/custom"));
    }

    @Test
    void callbackIsNotCached() {
        assertTrue(get("oauth/custom").headers().firstValue("Cache-Control").orElse("").contains("no-store"));
    }

    @Test
    void otherPathsAndMethodsAreLeftToApplication() {
        assertEquals(404, get("oauth/unknown").statusCode());
        assertEquals(404, get("oauth/custom/more").statusCode());
        assertNotEquals(302, post("oauth/custom", Map.of()).statusCode());
    }

    @Test
    void codeOfOtherAuthorizationFails() {
        var email = email();
        var stolen = mock.logIn(start(CUSTOM), claims(email, email, true));
        var code = stolen.substring(stolen.indexOf("&code="));
        assertFails(get(ProviderMock.callback(start(CUSTOM)) + code));
    }

    @Test
    void unexpectedAnswersOfProviderFail() {
        for (var answer : new String[] { "{\"error\":\"bad_verification_code\"}", "<html></html>", "", "[]", "null", "{\"access_token\":\"a\\nb\"}",
            "{\"access_token\":\"unknown\"}", "{\"access_token\":\"x\",\"token_type\":\"mac\"}", " ".repeat(TOO_LARGE), "[".repeat(NESTED) }) {
            mock.answerTokenWith(200, answer);
            assertFails(logIn(CUSTOM, "x", "x@example.com"));
        }

        mock.answerTokenWith(302, "{}");
        assertFails(logIn(CUSTOM, "x", "x@example.com"));
        mock.reset();

        for (var claims : new String[] { "{\"email\":\"x@example.com\"}", "{\"sub\":\" \"}", "{\"sub\":null}", "{\"sub\":\"" + "x".repeat(256) + "\"}", "x" }) {
            assertFails(get(mock.logIn(start(CUSTOM), claims)));
        }
    }

    @Test
    void loginWhichStartedBeforeLoginOfOtherUserDoesNotReplaceIt() {
        var victim = create();
        newBrowser();
        var other = email();
        var callback = mock.logIn(start(CUSTOM), claims(other, other, true));
        login(victim);
        assertFails(get(callback));
        assertLoggedIn(victim);
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(logIn(CUSTOM, other, other)));
        assertLoggedIn(other);
    }

    @Test
    void severalTabsCanLogIn() {
        var email = email();
        var callbacks = new String[MAX_PENDING + 1];

        for (var i = 0; i < callbacks.length; i++) {
            callbacks[i] = mock.logIn(start(CUSTOM), claims(email, email, true));
        }

        assertFails(get(callbacks[0]));
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(callbacks[1])));
    }

    @Test
    void loginBelongsToSubjectAndNotToEmail() {
        var email = signUp();
        newBrowser();
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(logIn(CUSTOM, email, email())));
        assertLoggedIn(email);
        newBrowser();
        assertRefused(logIn(CUSTOM, email.toUpperCase(), email), SecurityProviderStatus.NOT_LINKED);
    }

    @Test
    void userWhoMayNotSignUpIsRefused() {
        var body = submitLogin(ExternalLoginService.NO_SIGN_UP + email());
        assertTrue(body.contains(NOT_LINKED), body);
        assertFalse(body.contains(VERIFICATION_SENT), body);
    }

    @Test
    void blockedUserIsRefusedAsAnyOther() {
        var email = create();
        post("block", Map.of("email", email));
        assertRefused(logIn(CUSTOM, email, email), SecurityProviderStatus.NOT_LINKED);
        assertRefused(logInUnverified(email, email), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        assertEquals("", awaitNoMail(email));
    }

    @Test
    void loginWithoutEmailIsRefused() {
        for (var claims : new String[] { "{\"sub\":\"1\"}", "{\"sub\":1,\"email\":null}", "{\"sub\":1,\"email\":\"none\"}" }) {
            assertRefused(get(mock.logIn(start(CUSTOM), claims)), SecurityProviderStatus.NOT_LINKED);
        }
    }

    @Test
    void newUserWithUnverifiedEmailLogsInOnceVerified() {
        var email = email();
        assertRefused(logInUnverified(email, email), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        var link = awaitMail(email);
        assertRefused(logInUnverified(email, email), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        link = awaitMail(email);
        assertEquals("true", post("verify", Map.of("token", tokenOf(link))).body());
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(logInUnverified(email, email)));
        assertLoggedIn(email);
    }

    @Test
    void unverifiedEmailDoesNotTellWhetherUserExists() {
        var existing = create();
        assertRefused(logInUnverified(existing, existing), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        assertRefused(logInUnverified(existing, existing), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        assertEquals("", awaitNoMail(existing));
        var nobody = ExternalLoginService.NO_SIGN_UP + email();
        assertRefused(logInUnverified(nobody, nobody), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        logInUnverified(nobody, nobody);
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(NOT_LINKED) && body.contains(VERIFICATION_SENT), body);
    }

    @Test
    void verificationLinkIsNotMailedForAccountOfSomebodyElse() {
        var email = email();
        post("createunverified", Map.of("email", email));
        assertRefused(logInUnverified(email, email), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        assertEquals("", awaitNoMail(email));
    }

    @Test
    void existingUserLinksLoginAfterLoginInAnotherWay() {
        var email = create();
        get("user/page");
        assertRefused(logIn(CUSTOM, email, email), SecurityProviderStatus.NOT_LINKED);
        assertEquals(NONE, pendingLink());
        assertEquals(LOGIN_PAGE, redirectPath(login(email)));
        assertEquals(CUSTOM + " " + email, pendingLink());
        assertEquals("", linked());
        assertEquals("true", post("confirm", Map.of()).body());
        assertEquals(NONE, pendingLink());
        assertEquals(FALSE, post("confirm", Map.of()).body());
        assertEquals(CUSTOM, linked());
        newBrowser();
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(logIn(CUSTOM, email, email)));
        assertLoggedIn(email);
    }

    @Test
    void messageOfServletTellsOutcomeOfLastAction() {
        var email = create();
        logIn(CUSTOM, email, email);
        var refused = postForMessage("status", Map.of());
        assertTrue(refused.startsWith("NOT_LINKED error: ") && refused.contains(NOT_LINKED), refused);
        assertEquals("NONE none", postForMessage("status", Map.of()));
        logInUnverified(email, email);
        var verify = postForMessage("status", Map.of());
        assertTrue(verify.contains(NOT_LINKED) && verify.contains(VERIFICATION_SENT), verify);
        login(email);
        assertEquals("true info: " + LINKED, postForMessage("confirm", Map.of()));
        assertEquals("false error: " + LINK_FAILED, postForMessage("confirm", Map.of()));
        assertEquals("false error: " + WRONG_PASSWORD, postForMessage("link", Map.of("provider", CUSTOM, "password", "wrong")));
        assertEquals(" info: " + UNLINKED, postForMessage("unlink", Map.of("provider", CUSTOM)));
        assertEquals("LINKED info: " + LINKED, linkAndReadMessage());
    }

    private String linkAndReadMessage() {
        var subject = email();
        get(mock.logIn(location(link(CUSTOM, PASSWORD)), claims(subject, subject, true)));
        return postForMessage("status", Map.of());
    }

    @Test
    void canceledLinkStaysUnlinked() {
        var email = create();
        logIn(CUSTOM, email, email);
        login(email);
        post("cancel", Map.of());
        assertEquals(NONE, pendingLink());
        assertEquals("", linked());
        newBrowser();
        assertRefused(logIn(CUSTOM, email, email), SecurityProviderStatus.NOT_LINKED);
    }

    @Test
    void linkIsOnlyOfferedToUserWithItsEmailWhoLogsInAfterIt() {
        var email = create();
        var other = create();
        login(email);
        logIn(CUSTOM, email, email);
        assertLoggedIn(email);
        assertEquals(NONE, pendingLink());
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(email)));
        assertEquals(NONE, pendingLink());
        newBrowser();
        logIn(CUSTOM, email, email);
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(other)));
        assertEquals(NONE, pendingLink());
        assertEquals(LOGIN_PAGE, redirectPath(login(email)));
        assertEquals(CUSTOM + " " + email, pendingLink());
        post("logout", Map.of());
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(email)));
    }

    @Test
    void loginWithUnverifiedEmailIsNotOfferedToUserWithThatEmail() {
        var email = create();
        logInUnverified(email(), email);
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(email)));
        assertEquals(NONE, pendingLink());
        assertEquals(FALSE, post("confirm", Map.of()).body());
        assertEquals("", linked());
    }

    @Test
    void facesPageLinksLoginAndReturnsToPageWhichNeededLogin() {
        var email = create();
        get("user/page");
        logIn(CUSTOM, email, email);
        assertEquals(LOGIN_PAGE, redirectPath(submit(LOGIN_PAGE, Map.of("email", email, "password", PASSWORD), "login")));
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(CUSTOM + " " + email), body);
        assertEquals("/user/page", redirectPath(submit(LOGIN_PAGE, Map.of(), "confirm")));
        body = get(ACCOUNT_PAGE).body();
        assertTrue(body.contains(LINKED) && body.contains("linked: [custom]"), body);
    }

    @Test
    void facesPageLinksLoginByAjax() {
        var email = create();
        logIn(CUSTOM, email, email);
        login(email);
        assertPartialRedirect(submitAjax(LOGIN_PAGE, Map.of(), "confirmAjax", "@none"), TestConfig.LANDING_PAGE);
        assertEquals(CUSTOM, linked());
    }

    @Test
    void facesPageCancelsLink() {
        var email = create();
        logIn(CUSTOM, email, email);
        login(email);
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(submit(LOGIN_PAGE, Map.of(), "cancel")));
        assertEquals("", linked());
        assertEquals(NONE, status());
    }

    @Test
    void loginByProviderWaitsForCode() {
        var email = create();
        login(email);
        var app = new AuthenticatorApp(post("setup", Map.of()).body());
        var recoveryCode = post("enable", Map.of("password", PASSWORD, "code", app.nextCode())).body().split(",")[0];
        post("logout", Map.of());

        logIn(CUSTOM, email, email);
        assertEquals(LOGIN_PAGE, redirectPath(login(email)));
        assertEquals(NONE, pendingLink());
        assertEquals(LOGIN_PAGE, redirectPath(post("code", Map.of("code", app.nextCode()))));
        assertEquals("true", post("confirm", Map.of()).body());

        newBrowser();
        assertEquals(LOGIN_PAGE, redirectPath(logIn(CUSTOM, email, email)));
        assertEquals(NONE, status());
        assertNotLoggedIn();
        assertEquals("/user/whoami", redirectPath(post("code", Map.of("code", recoveryCode))));
        assertLoggedIn(email);
    }

    @Test
    void userWhoMustHaveMfaSetsItUpAfterLoginByProvider() {
        var email = signUp();
        post("require", Map.of("email", email));
        newBrowser();
        logIn(CUSTOM, email, email);
        assertNotLoggedIn();
        assertNotEquals("", post("enable", Map.of("code", new AuthenticatorApp(post("setup", Map.of()).body()).nextCode())).body());
        assertLoggedIn(email);
    }

    @Test
    void userWhoMayNotSetUpMfaIsRefusedAndToldSo() {
        var email = signUp();
        post("require", Map.of("email", email));
        post("forbidsetup", Map.of("email", email));
        newBrowser();
        assertRefused(logIn(CUSTOM, email, email), SecurityProviderStatus.MFA_SETUP_REFUSED);
        logIn(CUSTOM, email, email);
        var body = get(LOGIN_PAGE).body();
        assertTrue(body.contains(SETUP_REFUSED), body);
        assertNotLoggedIn();
    }

    @Test
    void rememberMeLastsBeyondSession() {
        var email = email();
        get(mock.logIn(start(CUSTOM), claims(email, email, true)));
        assertFalse(cookies().containsKey(REMEMBER_ME_COOKIE));
        get(mock.logIn(location(post("start", Map.of("provider", CUSTOM, "rememberMe", "true"))), claims(email, email, true)));
        assertTrue(cookies().containsKey(REMEMBER_ME_COOKIE));
        expireSession();
        assertLoggedIn(email);
    }

    @Test
    void loggedInUserLinksAndUnlinksLoginWithAnotherEmail() {
        var email = create();
        var subject = email();
        login(email);
        assertEquals(FALSE, link(UNVERIFIED, "wrong").body());
        assertEquals(FALSE, post("link", Map.of("provider", UNVERIFIED)).body());
        assertEquals(ACCOUNT_PAGE, redirectPath(get(mock.logIn(location(link(UNVERIFIED, PASSWORD)), unverifiedClaims(subject, subject)))));
        assertEquals(SecurityProviderStatus.LINKED.name(), status());
        assertEquals(UNVERIFIED, linked());
        newBrowser();
        logInUnverified(subject, subject);
        assertLoggedIn(email);
        post("unlink", Map.of("provider", UNVERIFIED));
        assertEquals("", linked());
        newBrowser();
        logInUnverified(subject, email);
        assertNotLoggedIn();
    }

    @Test
    void linkingReturnsToLandingPageWhenRefererIsNoPageOfApplication() {
        var email = create();
        login(email);

        for (var referer : new String[] { "https://evil.example//evil.example/x", "https://evil.example/other/x" }) {
            var start = post("link", Map.of("provider", CUSTOM, "password", PASSWORD), "Referer", referer);
            assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(ProviderMock.callback(location(start)) + "&error=access_denied")), referer);
        }
    }

    @Test
    void loginOfAnotherUserCannotBeLinked() {
        var other = signUp();
        var email = create();
        login(email);
        get(mock.logIn(location(link(CUSTOM, PASSWORD)), claims(other, email, true)));
        assertEquals(SecurityProviderStatus.LINK_FAILED.name(), status());
        assertEquals("", linked());
        assertLoggedIn(email);
    }

    @Test
    void loginIsOnlyLinkedToUserWhoStartedIt() {
        var email = create();
        var other = create();
        login(email);
        var callback = mock.logIn(location(link(CUSTOM, PASSWORD)), claims(email, email, true));
        login(other);
        get(callback);
        assertEquals("", linked());

        login(email);
        callback = mock.logIn(location(link(CUSTOM, PASSWORD)), claims(email, email, true));
        post("logout", Map.of());
        get(callback);
        assertNotLoggedIn();
    }

    @Test
    void unknownProviderIsRefused() {
        login(create());

        for (var fields : List.of(Map.of("provider", "unknown"), Map.<String, String>of())) {
            var message = "@SecurityConfig(oauthProviders) has no provider with name " + fields.get("provider");
            assertTrue(post("linkable", fields).body().startsWith(message));
            assertTrue(post("unlink", fields).body().startsWith(message));
        }
    }

    @Test
    void linkedProviderWhichIsNoLongerConfiguredCanBeUnlinked() {
        var email = create();
        login(email);
        post("linkdirectly", Map.of("provider", "removed", "email", email));
        assertEquals("removed", linked());
        assertEquals(" info: " + UNLINKED, postForMessage("unlink", Map.of("provider", "removed")));
        assertEquals("", linked());
    }

    @Test
    void userWithoutPasswordLinksOnlyAfterPasswordReset() {
        var email = signUp();
        assertEquals("false", post("link", Map.of("provider", UNVERIFIED)).body());
        assertEquals("false", link(UNVERIFIED, PASSWORD).body());
        assertEquals(CUSTOM, linked());
        assertEquals("false", linkable(UNVERIFIED));
        resetPassword(email);
        assertEquals("false", linkable(UNVERIFIED));
        login(email);
        assertEquals("true", linkable(UNVERIFIED));
        get(mock.logIn(location(link(UNVERIFIED, PASSWORD)), unverifiedClaims(email, email)));
        assertEquals(UNVERIFIED, linked());
        assertEquals("false", linkable(UNVERIFIED));
        assertEquals("true", linkable(CUSTOM));
    }

    @Test
    void facesPageRefusesToLinkForUserWithoutPassword() {
        signUp();
        assertFalse(get(ACCOUNT_PAGE).body().contains(PASSWORD_FIELD));
        var body = submit(ACCOUNT_PAGE, Map.of(), "link").body();
        assertTrue(body.contains(WRONG_PASSWORD), body);

        post("logout", Map.of());
        login(create());
        assertTrue(get(ACCOUNT_PAGE).body().contains(PASSWORD_FIELD));
    }

    @Test
    void facesPageLinksFromAccount() {
        var email = create();
        login(email);
        var body = submit(ACCOUNT_PAGE, Map.of("password", "wrong"), "link").body();
        assertTrue(body.contains(WRONG_PASSWORD), body);
        var update = updateOf(submitAjax(ACCOUNT_PAGE, Map.of("password", "wrong"), "linkAjax", MESSAGES), MESSAGES);
        assertTrue(update.contains(WRONG_PASSWORD), update);

        get(ProviderMock.callback(location(submit(ACCOUNT_PAGE, Map.of("password", PASSWORD), "link"))) + "&error=access_denied");
        body = get(ACCOUNT_PAGE).body();
        assertTrue(body.contains(LINK_FAILED), body);

        var authorizationURL = partialRedirect(submitAjax(ACCOUNT_PAGE, Map.of("password", PASSWORD), "linkAjax", MESSAGES));
        get(mock.logIn(authorizationURL, claims(email, email, true)));
        body = get(ACCOUNT_PAGE).body();
        assertTrue(body.contains(LINKED) && body.contains("linked: [custom]"), body);
        var unlinked = submitAjax(ACCOUNT_PAGE, Map.of(), "unlinkAjax", "form:linked " + MESSAGES);
        assertTrue(updateOf(unlinked, "form:linked").contains("linked: []"), unlinked.body());
        assertTrue(updateOf(unlinked, MESSAGES).contains(UNLINKED), unlinked.body());
    }

    @Test
    void passwordResetUnlinksLogins() {
        var email = email();
        logInUnverified(email, email);
        resetPassword(email);
        assertRefused(logInUnverified(email, email), SecurityProviderStatus.EMAIL_VERIFICATION_SENT);
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(email)));
        assertEquals("", linked());

        var verified = signUp();
        resetPassword(verified);
        newBrowser();
        assertRefused(logIn(CUSTOM, verified, verified), SecurityProviderStatus.NOT_LINKED);
    }

    @Test
    void unlinkForgetsRememberMeOfOtherDevices() {
        var email = signUp();
        post("logout", Map.of());
        get(mock.logIn(location(post("start", Map.of("provider", CUSTOM, "rememberMe", "true"))), claims(email, email, true)));
        expireSession();
        var otherDevice = browser();
        newBrowser();
        get(mock.logIn(location(post("start", Map.of("provider", CUSTOM, "rememberMe", "true"))), claims(email, email, true)));
        post("unlink", Map.of("provider", CUSTOM));
        expireSession();
        assertLoggedIn(email);
        switchTo(otherDevice);
        assertNotLoggedIn();
    }

    @Test
    void deletedUserLosesLogins() {
        var email = signUp();
        post("logout", Map.of());
        post("delete", Map.of("email", email));
        assertRefused(logIn(CUSTOM, email, ExternalLoginService.NO_SIGN_UP + email), SecurityProviderStatus.NOT_LINKED);
    }

    @Test
    void userIsFoundByPrimaryEmailAtGitHub() {
        var email = email();
        var emails = "[{\"email\":\"other@example.com\",\"primary\":false,\"verified\":true},{\"email\":\"" + email + "\",\"primary\":true,\"verified\":true}]";
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(mock.logIn(start(GITHUB), "{\"id\":" + email.hashCode() + ",\"email\":null}", emails))));
        assertLoggedIn(email);
    }

    @Test
    void userIsFoundByApplication() {
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(mock.logIn(start(FINDER), "{}"))));
        assertLoggedIn(TestUserFinder.EMAIL);
    }

    private static String email() {
        return UUID.randomUUID() + "@example.com";
    }

    private String create() {
        var email = email();
        post("create", Map.of("email", email));
        return email;
    }

    /**
     * Signs a new user up by {@link TestConfig#CUSTOM}, with its email as subject, and returns the email. The user is logged in.
     */
    private String signUp() {
        var email = email();
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(logIn(CUSTOM, email, email)));
        return email;
    }

    private void resetPassword(String email) {
        var link = post("createreset", Map.of("email", email)).body();
        assertEquals("true", post("reset", Map.of("token", tokenOf(link), "password", PASSWORD)).body());
    }

    private HttpResponse<String> login(String email) {
        return post("login", Map.of("email", email, "password", PASSWORD));
    }

    private String start(String provider) {
        return location(post("start", Map.of("provider", provider)));
    }

    private HttpResponse<String> link(String provider, String password) {
        return post("link", Map.of("provider", provider, "password", password), "Referer", baseURL + ACCOUNT_PAGE.substring(1));
    }

    private HttpResponse<String> logIn(String provider, String subject, String email) {
        return get(mock.logIn(start(provider), claims(subject, email, true)));
    }

    private HttpResponse<String> logInUnverified(String subject, String email) {
        return get(mock.logIn(start(UNVERIFIED), unverifiedClaims(subject, email)));
    }

    private String submitLogin(String email) {
        var response = logIn(CUSTOM, email, email);
        assertEquals(LOGIN_PAGE, redirectPath(response));
        return get(LOGIN_PAGE).body();
    }

    private String status() {
        return post("status", Map.of()).body();
    }

    private String pendingLink() {
        return post("pendinglink", Map.of()).body();
    }

    private String linkable(String provider) {
        return post("linkable", Map.of("provider", provider)).body();
    }

    private String linked() {
        return post("linked", Map.of()).body();
    }

    private void assertFails(HttpResponse<String> response) {
        assertRefused(response, SecurityProviderStatus.LOGIN_FAILED);
    }

    private void assertRefused(HttpResponse<String> response, SecurityProviderStatus status) {
        assertEquals(LOGIN_PAGE, redirectPath(response));
        assertEquals(status.name(), status());
    }

    private void assertLoggedIn(String email) {
        assertEquals(email, get("user/whoami").body());
    }

    private void assertNotLoggedIn() {
        assertEquals(LOGIN_PAGE, redirectPath(get("user/whoami")));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String claims(String subject, String email, boolean verified) {
        return "{\"sub\":\"" + subject + "\",\"email\":\"" + email + "\",\"email_verified\":" + verified + ",\"address\":{\"country\":\"x\"}}";
    }

    private static String unverifiedClaims(String subject, String email) {
        return "{\"key\":\"" + subject + "\",\"mail\":\"" + email + "\",\"email_verified\":true}";
    }

    private static String location(HttpResponse<String> response) {
        assertEquals(302, response.statusCode(), response.body());
        return response.headers().firstValue("Location").orElseThrow();
    }

    private static String partialRedirect(HttpResponse<String> response) {
        var start = "<redirect url=\"";
        var body = response.body();
        assertTrue(body.contains(start), body);
        var index = body.indexOf(start) + start.length();
        return body.substring(index, body.indexOf('"', index)).replace("&#38;", "&").replace("&amp;", "&");
    }

}
