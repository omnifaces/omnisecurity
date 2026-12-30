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
package org.omnifaces.security.test.mfa;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.mfa.AccountServlet.NONE;
import static org.omnifaces.security.test.mfa.AccountServlet.OUTDATED;
import static org.omnifaces.security.test.mfa.AccountServlet.PASSWORD;
import static org.omnifaces.security.test.mfa.AccountServlet.PENDING;
import static org.omnifaces.security.test.mfa.AccountServlet.SETUP_PENDING;
import static org.omnifaces.security.test.mfa.AccountServlet.SETUP_REFUSED;

import java.io.IOException;
import java.net.Socket;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.ShrinkWrap;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.mfa.other.SessionServlet;
import org.omnifaces.util.QrCodes;
import org.omnifaces.util.QrCodes.ErrorCorrection;

/**
 * A user with MFA is logged in only after a code of its authenticator app or a recovery code, each of which works once. Until then, the login waits in the
 * session, reaches no protected page, and sets no remember me cookie. A user who must have MFA and has none sets it up first, or is told to log in another way
 * when that is not allowed. Turning MFA on or off logs out the other sessions of the user. Each test has a user of its own, as the codes are limited per user.
 */
public class MfaIT extends OmniSecurityIT {

    private static final String SUCCESS = AuthenticationStatus.SUCCESS.name();
    private static final String SEND_FAILURE = AuthenticationStatus.SEND_FAILURE.name();
    private static final String WRONG_CODE = "000000";
    private static final String NEW_PASSWORD = "new secret";
    private static final String OTHER_APPLICATION = "Other";
    private static final String WHOAMI = "user/whoami";
    private static final String OTHER_PAGE = "/user/other";
    private static final String LOGIN_PAGE = "/login.xhtml";
    private static final String MFA_PAGE = "/user/mfa.xhtml";
    private static final String CODE_FAILED = "The code is wrong or expired.";
    private static final String MFA_DISABLED = "Two-factor authentication is turned off.";
    private static final String LOGIN_FAILED = "Login failed.";
    private static final String SETUP_REFUSED_MESSAGE = "You cannot log in this way. Use your other way to log in, such as a passkey.";
    private static final String PASSWORD_FAILED = "The current password is wrong.";
    private static final String TOO_MANY_ATTEMPTS = "Too many attempts. Try again later.";
    private static final int MAX_CODES = 5;
    private static final int PARALLEL_LOGINS = 4;
    private static final int LOGINS_AT_SAME_TIME = 20;
    private static final int RECOVERY_CODES = 10;
    private static final String MFA_UPDATES = "mfa messages";
    private static final Pattern RECOVERY_CODE = Pattern.compile("[A-Z2-7]{4}(?:-[A-Z2-7]{4}){5}(?=[,<]|$)");

    private final AtomicInteger users = new AtomicInteger();

    /**
     * A user with MFA, which is logged in by the current browser.
     */
    private record MfaUser(String email, AuthenticatorApp app, List<String> recoveryCodes) {
    }

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return addOmniFaces(createWebArchiveWithApp(MfaIT.class));
    }

    @Deployment(name = OTHER_APPLICATION, testable = false)
    public static WebArchive createOtherDeployment() {
        return ShrinkWrap.create(WebArchive.class, OTHER_APPLICATION + ".war").addClass(SessionServlet.class);
    }

    @Test
    void userGetsNoticeOfEachChange() {
        var user = createMfaUser();
        assertEquals(SecurityLoginChange.MFA_ENABLED.name(), awaitNotices(user.email()));
        post("recoverycodes", Map.of("code", WRONG_CODE));
        var recoveryCodes = findRecoveryCodes(post("recoverycodes", Map.of("code", user.app().nextCode())).body());
        assertEquals(SecurityLoginChange.RECOVERY_CODES_REPLACED.name(), awaitNotices(user.email()));
        post("changepassword", Map.of("password", "wrong", "newPassword", NEW_PASSWORD));
        post("changepassword", Map.of("password", PASSWORD, "newPassword", NEW_PASSWORD));
        assertEquals(SecurityLoginChange.PASSWORD_CHANGED.name(), awaitNotices(user.email()));
        post("disable", Map.of("code", WRONG_CODE));
        post("disable", Map.of("code", recoveryCodes.get(0)));
        assertEquals(SecurityLoginChange.MFA_DISABLED.name(), awaitNotices(user.email()));
    }

    @Test
    void userWhoSetsUpMfaAtLoginGetsNotice() {
        var email = createUser(PASSWORD);
        post("require", Map.of("email", email));
        login(email);
        enable(email, "");
        assertEquals(SecurityLoginChange.MFA_ENABLED.name(), awaitNotices(email));
    }

    @Test
    void loginWaitsForCode() {
        var user = createMfaUser();
        newBrowser();
        assertEquals(SEND_FAILURE, login(user.email()));
        assertEquals(PENDING, pending());
        assertNotLoggedIn();
        assertEquals(SEND_FAILURE, code(WRONG_CODE));
        assertEquals(PENDING, pending());
        assertNotLoggedIn();
        assertEquals(SUCCESS, code(user.app().nextCode()));
        assertEquals(NONE, pending());
        assertLoggedIn(user.email());
    }

    @Test
    void wrongPasswordDoesNotWaitForCode() {
        var user = createMfaUser();
        newBrowser();
        assertEquals(SEND_FAILURE, login(user.email(), "wrong", false).body());
        assertEquals(NONE, pending());
        login(user.email());
        assertEquals(PENDING, pending());
        assertEquals(SEND_FAILURE, login(user.email(), "wrong", false).body());
        assertEquals(NONE, pending());
    }

    @Test
    void userWithoutMfaLogsInAtOnce() {
        var email = createUser(PASSWORD);
        assertEquals(SUCCESS, login(email));
        assertEquals(NONE, pending());
    }

    @Test
    void codeWithoutWaitingLoginFails() {
        var user = createMfaUser();
        newBrowser();
        assertEquals(SEND_FAILURE, code(user.app().nextCode()));
        assertNotLoggedIn();
    }

    @Test
    void sessionIdChangesOnBothSteps() {
        var user = createMfaUser();
        newBrowser();
        get(LOGIN_PAGE);
        var first = cookies().get(SESSION_COOKIE);
        login(user.email());
        var second = cookies().get(SESSION_COOKIE);
        code(user.app().nextCode());
        var third = cookies().get(SESSION_COOKIE);
        assertNotEquals(first, second);
        assertNotEquals(second, third);
    }

    @Test
    void sessionIdChangesWhenTurnedOnAndOff() {
        var email = createUser(PASSWORD);
        login(email);
        var app = scan();
        var first = cookies().get(SESSION_COOKIE);
        post("enable", Map.of("password", PASSWORD, "code", app.nextCode()));
        var second = cookies().get(SESSION_COOKIE);
        assertEquals("true", post("disable", Map.of("code", app.nextCode())).body());
        assertNotEquals(first, second);
        assertNotEquals(second, cookies().get(SESSION_COOKIE));
    }

    @Test
    void logoutForgetsWaitingLogin() {
        var user = createMfaUser();
        newBrowser();
        login(user.email());
        assertEquals(PENDING, pending());
        post("logout", Map.of());
        assertEquals(NONE, pending());
        assertEquals(SEND_FAILURE, code(user.app().nextCode()));
    }

    @Test
    void codeWorksOnce() {
        var user = createMfaUser();
        var code = user.app().nextCode();
        newBrowser();
        login(user.email());
        assertEquals(SUCCESS, code(code));
        newBrowser();
        login(user.email());
        assertEquals(SEND_FAILURE, code(code));
        assertNotLoggedIn();
    }

    @Test
    void codeWhichIsSentTwiceAtTheSameTimeWorksOnce() {
        var user = createMfaUser();
        var code = Map.of("code", user.app().nextCode());
        var browsers = Stream.generate(() -> {
            newBrowser();
            login(user.email());
            return browser();
        }).limit(PARALLEL_LOGINS).toList();
        var attempts = browsers.stream().map(browser -> CompletableFuture.supplyAsync(() -> postBy(browser, "code", code))).toList();
        assertEquals(1, attempts.stream().map(CompletableFuture::join).filter(SUCCESS::equals).count());
    }

    @Test
    void recoveryCodeWorksOnceInAnyForm() {
        var user = createMfaUser();
        assertEquals(RECOVERY_CODES, user.recoveryCodes().size());
        var recoveryCode = user.recoveryCodes().get(0);
        newBrowser();
        login(user.email());
        assertEquals(SUCCESS, code(recoveryCode.toLowerCase().replace('-', ' ')));
        assertLoggedIn(user.email());
        newBrowser();
        login(user.email());
        assertEquals(SEND_FAILURE, code(recoveryCode));
        assertEquals(SUCCESS, code(user.recoveryCodes().get(1)));
    }

    @Test
    void recoveryCodeOfAnotherUserFails() {
        var user = createMfaUser();
        newBrowser();
        var other = createMfaUser();
        newBrowser();
        login(user.email());
        assertEquals(SEND_FAILURE, code(other.recoveryCodes().get(0)));
        login(other.email());
        assertEquals(SUCCESS, code(other.recoveryCodes().get(0)));
    }

    @Test
    void codesAreLimitedPerUser() {
        var user = createMfaUser();
        newBrowser();
        login(user.email());

        for (var attempt = 2; attempt <= MAX_CODES; attempt++) { // Turning MFA on took the first.
            assertEquals(SEND_FAILURE, code(WRONG_CODE));
        }

        assertEquals(SEND_FAILURE + " LIMITED", code(user.recoveryCodes().get(0)));
        assertNotLoggedIn();
    }

    @Test
    void rememberMeCookieComesWithCodeAndLogsInWithoutCode() {
        var user = createMfaUser();
        newBrowser();
        assertFalse(setsCookie(login(user.email(), PASSWORD, true), REMEMBER_ME_COOKIE));
        assertTrue(setsCookie(post("code", Map.of("code", user.app().nextCode())), REMEMBER_ME_COOKIE));
        expireSession();
        assertLoggedIn(user.email());
    }

    @Test
    void passwordChangeEndsWaitingLogin() {
        var user = createMfaUser();
        newBrowser();
        login(user.email());
        post("sethash", Map.of("email", user.email(), "password", NEW_PASSWORD));
        assertEquals(SEND_FAILURE, code(user.app().nextCode()));
        assertEquals(NONE, pending());
        assertNotLoggedIn();
    }

    @Test
    void unverifiedEmailEndsWaitingLogin() {
        var user = createMfaUser();
        newBrowser();
        login(user.email());
        post("unverify", Map.of("email", user.email()));
        assertEquals(SEND_FAILURE, code(user.app().nextCode()));
        assertEquals(NONE, pending());
    }

    @Test
    void loginWhichReplacesOutdatedPasswordHashWaitsForCode() {
        var email = createUser(PASSWORD);
        login(email);
        var user = enable(email, PASSWORD);
        post("sethash", Map.of("email", email, "password", OUTDATED));
        newBrowser();
        login(email, OUTDATED, false);
        assertEquals(PENDING, pending());
        assertEquals(SUCCESS, code(user.app().nextCode()));
    }

    @Test
    void logoutOtherSessionsAndForgetEveryRememberMeWhenTurnedOn() {
        var email = createUser(PASSWORD);
        login(email, PASSWORD, true);
        var other = browser();
        newBrowser();
        login(email, PASSWORD, true);
        enable(email, PASSWORD);
        assertLoggedIn(email);
        expireSession();
        assertNotLoggedIn();
        switchTo(other);
        assertNotLoggedIn();
    }

    @Test
    void turningOnNeedsCurrentPasswordAndCode() {
        var email = createUser(PASSWORD);
        login(email);
        var code = scan().nextCode();
        assertEquals("", post("enable", Map.of("code", code)).body());
        assertEquals("", post("enable", Map.of("password", "wrong", "code", code)).body());
        assertEquals("", post("enable", Map.of("password", PASSWORD, "code", WRONG_CODE)).body());
        assertNotEquals("", post("enable", Map.of("password", PASSWORD, "code", code)).body());
        assertEquals(NONE, post("setup", Map.of()).body());
    }

    @Test
    void turningOnTwiceAtTheSameTimeWorksOnce() {
        var email = createUser(PASSWORD);
        login(email);
        var app = scan();
        var fields = Map.of("password", PASSWORD, "code", app.nextCode());
        var browser = browser();
        var attempts = Stream.generate(() -> CompletableFuture.supplyAsync(() -> postBy(browser, "enable", fields))).limit(2).toList();
        var shown = attempts.stream().map(CompletableFuture::join).map(MfaIT::findRecoveryCodes).filter(codes -> !codes.isEmpty()).toList();
        assertEquals(1, shown.size());
        newBrowser();
        login(email);
        assertEquals(SUCCESS, code(shown.get(0).get(0)));
    }

    @Test
    void responsesWithSecretOrRecoveryCodesAreNotCached() {
        login(createUser(PASSWORD));
        var setup = post("setup", Map.of());
        var enabled = post("enable", Map.of("password", PASSWORD, "code", new AuthenticatorApp(setup.body()).nextCode()));
        var replaced = post("recoverycodes", Map.of("code", findRecoveryCodes(enabled.body()).get(0)));
        assertEquals(RECOVERY_CODES, findRecoveryCodes(replaced.body()).size());
        newBrowser();
        login(createUser(PASSWORD));
        Stream.of(setup, enabled, replaced, get(MFA_PAGE))
            .forEach(response -> assertTrue(response.headers().allValues("Cache-Control").toString().contains("no-store"), response.headers().map()::toString));
    }

    @Test
    void userCanSetUpMfaWhenResponseIsCommittedAlready() {
        login(createUser(PASSWORD));
        var setup = post("latesetup", Map.of()).body();
        var enabled = post("enable", Map.of("password", PASSWORD, "code", new AuthenticatorApp(setup).nextCode()));
        assertEquals(RECOVERY_CODES, findRecoveryCodes(enabled.body()).size());
    }

    @Test
    void userWithoutPasswordTurnsOnOnlyAfterPasswordReset() {
        var email = createUser(null);
        assertEquals(SUCCESS, post("link", Map.of("token", createToken(LinkKind.MAGIC_LINK, email))).body());
        var code = WRONG_CODE;
        assertEquals("", post("enable", Map.of("code", code)).body());
        assertEquals("", post("enable", Map.of("password", PASSWORD, "code", code)).body());
        post("reset", Map.of("token", createToken(LinkKind.PASSWORD_RESET, email), "password", PASSWORD));
        assertNotEquals("", post("enable", Map.of("password", PASSWORD, "code", scan().nextCode())).body());
    }

    @Test
    void setupIsAvailableToLoggedInUserWithPasswordAndVerifiedEmailAndWithoutMfa() {
        assertEquals("false", setupAvailable());

        var email = createUser(PASSWORD);
        login(email);
        assertEquals("true", setupAvailable());
        enable(email, PASSWORD);
        assertEquals("false", setupAvailable());

        newBrowser();
        login(createRequiredUser());
        assertEquals("false", setupAvailable());

        newBrowser();
        post("link", Map.of("token", createToken(LinkKind.MAGIC_LINK, createUser(null))));
        assertEquals("false", setupAvailable());
        assertEquals(NONE, post("setup", Map.of()).body());
    }

    @Test
    void setupNeedsLogin() {
        assertEquals(NONE, post("setup", Map.of()).body());
        assertEquals("", post("enable", Map.of("password", PASSWORD, "code", WRONG_CODE)).body());
    }

    @Test
    void setupUriNamesIssuerAndEmailAndStaysTheSame() {
        var email = createUser(PASSWORD);
        login(email);
        var uri = post("setup", Map.of()).body();
        assertTrue(uri.startsWith("otpauth://totp/Test%20app:" + email.replace("@", "%40") + "?secret="), uri);
        assertTrue(uri.endsWith("&issuer=Test%20app&algorithm=SHA1&digits=6&period=30"), uri);
        assertEquals(uri, post("setup", Map.of()).body());
    }

    @Test
    void sessionOffersEachUserItsOwnSecret() {
        var first = createRequiredUser();
        var second = createRequiredUser();
        login(first);
        var secret = scan().secret();
        login(second);
        assertNotEquals(secret, scan().secret());
    }

    @Test
    void turningOffNeedsCodeAndLogsOutOtherSessions() {
        var user = createMfaUser();
        var current = browser();
        newBrowser();
        login(user.email());
        code(user.recoveryCodes().get(0));
        assertLoggedIn(user.email());
        var other = browser();
        switchTo(current);
        assertEquals("false", post("disable", Map.of("code", WRONG_CODE)).body());
        assertEquals("true", post("disable", Map.of("code", user.app().nextCode())).body());
        assertLoggedIn(user.email());
        switchTo(other);
        assertNotLoggedIn();
        assertEquals(SUCCESS, login(user.email()));
    }

    @Test
    void messageOfServletTellsOutcomeOfLastAction() {
        var email = createUser(PASSWORD);
        login(email);
        var app = scan();
        var code = app.nextCode();
        assertEquals(" error: " + PASSWORD_FAILED, postForMessage("enable", Map.of("password", "wrong", "code", code)));
        assertEquals(" error: " + CODE_FAILED, postForMessage("enable", Map.of("password", PASSWORD, "code", WRONG_CODE)));
        var enabled = postForMessage("enable", Map.of("password", PASSWORD, "code", code));
        assertTrue(enabled.endsWith(" none"), enabled);
        var recoveryCode = enabled.split("[, ]")[0];
        newBrowser();
        assertEquals(SEND_FAILURE + " none", postForMessage("login", Map.of("email", email, "password", PASSWORD)));
        assertEquals(SEND_FAILURE + " error: " + CODE_FAILED, postForMessage("code", Map.of("code", WRONG_CODE)));
        assertEquals(SUCCESS + " none", postForMessage("code", Map.of("code", recoveryCode)));
    }

    @Test
    void messageOfServletTellsWhetherMfaIsTurnedOff() {
        var user = createMfaUser();
        assertEquals(" error: " + CODE_FAILED, postForMessage("recoverycodes", Map.of("code", WRONG_CODE)));
        assertEquals("false error: " + CODE_FAILED, postForMessage("disable", Map.of("code", WRONG_CODE)));
        assertEquals("true info: " + MFA_DISABLED, postForMessage("disable", Map.of("code", user.app().nextCode())));
    }

    @Test
    void messageOfServletTellsWhyRightPasswordIsRefused() {
        var refused = postForMessage("login", Map.of("email", createUserWithoutSetup(), "password", PASSWORD));
        assertTrue(refused.endsWith(" error: " + SETUP_REFUSED_MESSAGE), refused);
        var email = createUser(PASSWORD);
        post("unverify", Map.of("email", email));
        var unverified = postForMessage("login", Map.of("email", email, "password", PASSWORD));
        assertTrue(unverified.contains(" error: ") && !unverified.contains("Login failed."), unverified);
    }

    @Test
    void newRecoveryCodesReplaceOldOnes() {
        var user = createMfaUser();
        assertEquals("", post("recoverycodes", Map.of("code", WRONG_CODE)).body());
        var recoveryCodes = post("recoverycodes", Map.of("code", user.app().nextCode())).body().split(",");
        assertEquals(RECOVERY_CODES, recoveryCodes.length);
        newBrowser();
        login(user.email());
        assertEquals(SEND_FAILURE, code(user.recoveryCodes().get(0)));
        assertEquals(SUCCESS, code(recoveryCodes[0]));
    }

    @Test
    void passwordChangeForgetsOwnRememberMeAndOfferedSecret() {
        var email = createUser(PASSWORD);
        login(email, PASSWORD, true);
        var offered = post("setup", Map.of()).body();
        assertEquals("true", post("changepassword", Map.of("password", PASSWORD, "newPassword", NEW_PASSWORD)).body());
        assertNotEquals(offered, post("setup", Map.of()).body());
        assertLoggedIn(email);
        expireSession();
        assertNotLoggedIn();
    }

    @Test
    void passwordResetReplacesSecretOfferedToWaitingLogin() {
        var email = createRequiredUser();
        login(email);
        var offered = post("setup", Map.of()).body();
        var shared = browser();
        newBrowser();
        assertEquals("true", post("reset", Map.of("token", createToken(LinkKind.PASSWORD_RESET, email), "password", NEW_PASSWORD)).body());
        switchTo(shared);
        login(email, NEW_PASSWORD, false);
        assertEquals(SETUP_PENDING, pending());
        assertNotEquals(offered, post("setup", Map.of()).body());
    }

    @Test
    void passwordChangeKeepsMfaAndCurrentSession() {
        var user = createMfaUser();
        assertEquals("true", post("changepassword", Map.of("password", PASSWORD, "newPassword", NEW_PASSWORD)).body());
        assertLoggedIn(user.email());
        newBrowser();
        assertEquals(SEND_FAILURE, login(user.email(), NEW_PASSWORD, false).body());
        assertEquals(PENDING, pending());
    }

    @Test
    void magicLinkWaitsForCode() {
        var user = createMfaUser();
        newBrowser();
        assertEquals(SEND_FAILURE, post("link", Map.of("token", createToken(LinkKind.MAGIC_LINK, user.email()))).body());
        assertEquals(PENDING, pending());
        assertEquals(SUCCESS, code(user.app().nextCode()));
        assertLoggedIn(user.email());
    }

    @Test
    void autoLoginOfPasswordResetWaitsForCode() {
        var user = createMfaUser();
        newBrowser();
        assertEquals("true", reset(user.email()));
        assertNotLoggedIn();
        assertEquals(PENDING, pending());
        assertEquals(SEND_FAILURE, code(WRONG_CODE));
        assertNotLoggedIn();
        assertEquals(SUCCESS, code(user.app().nextCode()));
        assertLoggedIn(user.email());
    }

    @Test
    void autoLoginOfPasswordResetLogsOutCallerAndWaitsForCode() {
        var user = createMfaUser();
        assertLoggedIn(user.email());
        assertEquals("true", reset(user.email()));
        assertNotLoggedIn();
        assertEquals(PENDING, pending());
    }

    @Test
    void autoLoginOfEmailVerificationWaitsForCode() {
        var user = createMfaUser();
        post("unverify", Map.of("email", user.email()));
        newBrowser();
        assertEquals("true", post("verify", Map.of("token", createToken(LinkKind.EMAIL_VERIFICATION, user.email()))).body());
        assertNotLoggedIn();
        assertEquals(PENDING, pending());
        assertEquals(SUCCESS, code(user.app().nextCode()));
        assertLoggedIn(user.email());
    }

    @Test
    void autoLoginOfPasswordResetLogsOutOtherCallerAndWaitsForCode() {
        var user = createMfaUser();
        newBrowser();
        login(createUser(PASSWORD));
        assertEquals("true", reset(user.email()));
        assertNotLoggedIn();
        assertEquals(PENDING, pending());
    }

    @Test
    void facesPasswordResetShowsSetupForm() {
        var email = createRequiredUser();
        assertEquals(LOGIN_PAGE, redirectPath(facesReset(email)));
        assertEquals(SETUP_PENDING, pending());
        assertTrue(get(LOGIN_PAGE.substring(1)).body().contains("setupForm"));
    }

    @Test
    void facesPasswordResetShowsLoginFormWhenSetupIsRefused() {
        var email = createUserWithoutSetup();
        assertEquals(LOGIN_PAGE, redirectPath(facesReset(email)));
        assertEquals(NONE, pending());
        var page = get(LOGIN_PAGE.substring(1)).body();
        assertTrue(page.contains("Your password is reset.") && page.contains("form:login"), page);
    }

    @Test
    void facesEmailVerificationShowsCodeFormWithMessage() {
        var user = createMfaUser();
        post("unverify", Map.of("email", user.email()));
        newBrowser();
        assertEquals(LOGIN_PAGE, redirectPath(submit("verify.xhtml?token=" + createToken(LinkKind.EMAIL_VERIFICATION, user.email()), Map.of(), "verify")));
        var page = get(LOGIN_PAGE.substring(1)).body();
        assertTrue(page.contains("Your email is verified.") && page.contains("codeForm"), page);
    }

    @Test
    void autoLoginOfOtherLinksWaitsForSetup() {
        var email = createRequiredUser();
        assertEquals("true", reset(email));
        assertNotLoggedIn();
        assertEquals(SETUP_PENDING, pending());
        post("unverify", Map.of("email", email));
        newBrowser();
        assertEquals("true", post("verify", Map.of("token", createToken(LinkKind.EMAIL_VERIFICATION, email))).body());
        assertNotLoggedIn();
        assertEquals(SETUP_PENDING, pending());
    }

    @Test
    void passwordResetSucceedsWithoutLoginWhenSetupIsRefused() {
        var email = createUserWithoutSetup();
        assertEquals("true", reset(email));
        assertNotLoggedIn();
        assertEquals(NONE, pending());
        assertEquals(SEND_FAILURE + SETUP_REFUSED, login(email, NEW_PASSWORD, false).body());
    }

    @Test
    void usedPasswordResetLinkLeavesWaitingLoginAlone() {
        var user = createMfaUser();
        newBrowser();
        var fields = Map.of("token", createToken(LinkKind.PASSWORD_RESET, user.email()), "password", NEW_PASSWORD);
        assertEquals("true", post("reset", fields).body());
        assertEquals("false", post("reset", fields).body());
        assertEquals(PENDING, pending());
    }

    @Test
    void facesPasswordResetShowsCodeFormWithMessage() {
        var user = createMfaUser();
        newBrowser();
        assertEquals(LOGIN_PAGE, redirectPath(facesReset(user.email())));
        assertNotLoggedIn();
        assertEquals(PENDING, pending());
        var page = get(LOGIN_PAGE.substring(1)).body();
        assertTrue(page.contains("Your password is reset.") && page.contains("codeForm"), page);
    }

    @Test
    void autoLoginOfOtherLinksLogsInWithoutMfa() {
        var email = createUser(PASSWORD);
        assertEquals("true", post("reset", Map.of("token", createToken(LinkKind.PASSWORD_RESET, email), "password", NEW_PASSWORD)).body());
        assertLoggedIn(email);
    }

    @Test
    void userWhoMustHaveMfaSetsItUpBeforeLogin() {
        var email = createRequiredUser();
        assertEquals(SEND_FAILURE, login(email, PASSWORD, true).body());
        assertEquals(SETUP_PENDING, pending());
        assertNotLoggedIn();
        assertEquals(SEND_FAILURE, code(WRONG_CODE));
        var app = scan();
        assertEquals("", post("enable", Map.of("code", WRONG_CODE)).body());
        assertNotLoggedIn();
        var response = post("enable", Map.of("code", app.nextCode()));
        assertEquals(RECOVERY_CODES, response.body().split(",").length);
        assertTrue(setsCookie(response, REMEMBER_ME_COOKIE));
        assertLoggedIn(email);
        newBrowser();
        login(email);
        assertEquals(PENDING, pending());
    }

    @Test
    void loginTellsThatSetupIsRefusedOnlyWhenPasswordMatches() {
        var email = createUserWithoutSetup();
        assertEquals(SEND_FAILURE + SETUP_REFUSED, login(email));
        assertEquals(NONE, pending());
        assertEquals(SEND_FAILURE, login(email, "wrong", false).body());
        assertNotLoggedIn();
    }

    @Test
    void magicLinkTellsThatSetupIsRefused() {
        var email = createUserWithoutSetup();
        var token = Map.of("token", createToken(LinkKind.MAGIC_LINK, email));
        assertEquals(SEND_FAILURE + SETUP_REFUSED, post("link", token).body());
        assertEquals(NONE, pending());
        assertEquals(SEND_FAILURE, post("link", token).body());
        assertNotLoggedIn();
    }

    @Test
    void facesPageTellsThatSetupIsRefusedOnlyWhenPasswordMatches() {
        var email = createUserWithoutSetup();
        var refused = submit(LOGIN_PAGE, Map.of("email", email, "password", PASSWORD), "login").body();
        assertTrue(refused.contains(SETUP_REFUSED_MESSAGE) && !refused.contains(LOGIN_FAILED), refused);
        var failed = submit(LOGIN_PAGE, Map.of("email", email, "password", "wrong"), "login").body();
        assertTrue(failed.contains(LOGIN_FAILED) && !failed.contains(SETUP_REFUSED_MESSAGE), failed);
    }

    @Test
    void sessionAndRememberMeEndWhenMfaBecomesRequired() {
        var email = createUser(PASSWORD);
        login(email, PASSWORD, true);
        assertLoggedIn(email);
        post("require", Map.of("email", email));
        assertNotLoggedIn();
    }

    @Test
    void turningOffRequiredMfaLogsOutAndAsksForNewSetup() {
        var user = createMfaUser();
        post("require", Map.of("email", user.email()));
        assertLoggedIn(user.email());
        assertEquals("true", post("disable", Map.of("code", user.app().nextCode())).body());
        assertNotLoggedIn();
        login(user.email());
        assertEquals(SETUP_PENDING, pending());
    }

    @Test
    void facesPageAsksForCodeAndReturnsToPageWhichNeededLogin() {
        var user = createMfaUser();
        newBrowser();
        assertEquals(LOGIN_PAGE, redirectPath(get(OTHER_PAGE)));
        assertEquals(LOGIN_PAGE, redirectPath(submit(LOGIN_PAGE, Map.of("email", user.email(), "password", PASSWORD), "login")));
        var refused = submit(LOGIN_PAGE, Map.of("code", WRONG_CODE), "loginByCode");
        assertTrue(refused.body().contains(CODE_FAILED), refused.body());
        assertEquals(OTHER_PAGE, redirectPath(submit(LOGIN_PAGE, Map.of("code", user.app().nextCode()), "loginByCode")));
        assertLoggedIn(user.email());
    }

    @Test
    void facesPageSetsUpRequiredMfaAndReturnsToPageWhichNeededLogin() {
        var email = createRequiredUser();
        assertEquals(LOGIN_PAGE, redirectPath(get(OTHER_PAGE)));
        assertEquals(LOGIN_PAGE, redirectPath(submit(LOGIN_PAGE, Map.of("email", email, "password", PASSWORD), "login")));
        var app = scan(get(LOGIN_PAGE).body());
        var enabled = submit(LOGIN_PAGE, Map.of("code", app.nextCode()), "enable");
        assertEquals(RECOVERY_CODES, findRecoveryCodes(enabled.body()).size(), enabled.body());
        assertEquals(OTHER_PAGE, redirectPath(submit(LOGIN_PAGE, Map.of(), "continue")));
        assertLoggedIn(email);
    }

    @Test
    void facesPageTurnsMfaOnAndOff() {
        var email = createUser(PASSWORD);
        login(email);
        var app = scan(get(MFA_PAGE).body());
        var code = app.nextCode();
        var wrongPassword = submit(MFA_PAGE, Map.of("password", "wrong", "code", code), "enable").body();
        assertTrue(wrongPassword.contains(PASSWORD_FAILED), wrongPassword);
        assertFalse(wrongPassword.contains(CODE_FAILED), wrongPassword);
        var enabled = submit(MFA_PAGE, Map.of("password", PASSWORD, "code", code), "enable").body();
        assertTrue(enabled.contains("MFA is on."), enabled);
        assertTrue(enabled.contains("The user has a secret."), enabled);
        var recoveryCodes = findRecoveryCodes(enabled);
        assertEquals(RECOVERY_CODES, recoveryCodes.size(), enabled);
        var replaced = submit(MFA_PAGE, Map.of("code", recoveryCodes.get(0)), "replace").body();
        assertEquals(RECOVERY_CODES, findRecoveryCodes(replaced).size(), replaced);
        var refused = submit(MFA_PAGE, Map.of("code", recoveryCodes.get(1)), "disable").body();
        assertTrue(refused.contains(CODE_FAILED), refused);
        assertFalse(refused.contains(MFA_DISABLED), refused);
        var disabled = submit(MFA_PAGE, Map.of("code", app.nextCode()), "disable").body();
        assertTrue(disabled.contains(MFA_DISABLED), disabled);
        assertTrue(disabled.contains("MFA is off."), disabled);
        assertTrue(disabled.contains("The user has no secret."), disabled);
        var limited = submit(MFA_PAGE, Map.of("password", PASSWORD, "code", WRONG_CODE), "enable").body();
        assertTrue(limited.contains(CODE_FAILED), limited);
        limited = submit(MFA_PAGE, Map.of("password", PASSWORD, "code", WRONG_CODE), "enable").body();
        assertTrue(limited.contains(TOO_MANY_ATTEMPTS), limited);
    }

    @Test
    void facesPageAsksForCodeByAjax() {
        var user = createMfaUser();
        newBrowser();
        login(user.email());
        var refused = updateOf(submitAjax(LOGIN_PAGE, Map.of("code", WRONG_CODE), "loginByCodeAjax", "messages"), "messages");
        assertTrue(refused.contains(CODE_FAILED), refused);
        assertPartialRedirect(submitAjax(LOGIN_PAGE, Map.of("code", user.app().nextCode()), "loginByCodeAjax", "messages"), "/" + WHOAMI);
        assertLoggedIn(user.email());
    }

    @Test
    void facesPageSetsUpRequiredMfaByAjax() {
        var email = createRequiredUser();
        login(email);
        var app = scan(get(LOGIN_PAGE).body());
        var enabled = updateOf(submitAjax(LOGIN_PAGE, Map.of("code", app.nextCode()), "enableAjax", MFA_UPDATES), "mfa");
        assertEquals(RECOVERY_CODES, findRecoveryCodes(enabled).size(), enabled);
        assertPartialRedirect(submitAjax(LOGIN_PAGE, Map.of(), "continueAjax", "@none"), "/" + WHOAMI);
        assertLoggedIn(email);
    }

    @Test
    void facesPageTurnsMfaOnAndOffByAjax() {
        var email = createUser(PASSWORD);
        login(email);
        var app = scan(get(MFA_PAGE).body());
        var refused = submitAjax(MFA_PAGE, Map.of("password", PASSWORD, "code", WRONG_CODE), "enableAjax", MFA_UPDATES);
        assertTrue(updateOf(refused, "messages").contains(CODE_FAILED), refused.body());
        assertTrue(updateOf(refused, "mfa").contains("MFA is off."), refused.body());
        var enabled = updateOf(submitAjax(MFA_PAGE, Map.of("password", PASSWORD, "code", app.nextCode()), "enableAjax", MFA_UPDATES), "mfa");
        assertTrue(enabled.contains("MFA is on."), enabled);
        assertTrue(enabled.contains("The user has a secret."), enabled);
        var recoveryCodes = findRecoveryCodes(enabled);
        assertEquals(RECOVERY_CODES, recoveryCodes.size(), enabled);
        var replaced = updateOf(submitAjax(MFA_PAGE, Map.of("code", recoveryCodes.get(0)), "replaceAjax", MFA_UPDATES), "mfa");
        var newRecoveryCodes = findRecoveryCodes(replaced);
        assertEquals(RECOVERY_CODES, newRecoveryCodes.size(), replaced);
        var replacedByUsedCode = submitAjax(MFA_PAGE, Map.of("code", recoveryCodes.get(0)), "replaceAjax", MFA_UPDATES);
        assertTrue(updateOf(replacedByUsedCode, "messages").contains(CODE_FAILED), replacedByUsedCode.body());
        var disabled = updateOf(submitAjax(MFA_PAGE, Map.of("code", newRecoveryCodes.get(0)), "disableAjax", MFA_UPDATES), "mfa");
        assertTrue(disabled.contains("MFA is off."), disabled);
        assertTrue(disabled.contains("The user has no secret."), disabled);
        assertNotEquals(app.secret(), scan(disabled).secret());
    }

    @Test
    void loginHeldBackInLeakedSessionDoesNotGetLoginOfOtherUser() throws Exception {
        var attacker = createMfaUser();
        var victim = createUser(PASSWORD);
        var leaked = anonymousSession();

        try (var held = new HeldPost("login", leaked, Map.of("email", attacker.email(), "password", PASSWORD))) {
            assertEquals(SUCCESS, login(victim));
            assertNotLoggedInBy(leaked);
            assertNotLoggedInBy(held.release());
        }
    }

    @Test
    void authenticationHeldBackInLeakedSessionDoesNotGetLoginOfOtherUser() throws Exception {
        assertHeldBackAuthenticationIsRefused("authenticate");
    }

    @Test
    void authenticationHeldBackInRequestListenerDoesNotGetLoginOfOtherUser() throws Exception {
        assertHeldBackAuthenticationIsRefused("authenticate?" + BodyReadingListener.LISTEN);
    }

    @Test
    void loginByRememberMeDoesNotKeepSessionIdOfOtherApplication() {
        var email = createUser(PASSWORD);
        login(email, PASSWORD, true);
        var token = cookies().get(REMEMBER_ME_COOKIE);
        var known = sessionOfOtherApplication();
        newBrowser();
        addCookie(SESSION_COOKIE, known);
        addCookie(REMEMBER_ME_COOKIE, token);
        assertLoggedIn(email);
        assertNotLoggedInBy(known);
    }

    @Test
    void waitingLoginDoesNotKeepSessionIdOfOtherApplication() throws Exception {
        var email = createRequiredUser();
        var known = sessionOfOtherApplication();

        try (var login = new HeldPost("login", known, Map.of("email", email, "password", PASSWORD))) {
            assertEquals(SETUP_PENDING, pendingBy(login.release()));
            assertEquals(NONE, pendingBy(known));
        }
    }

    @Test
    void pageHeldBackWithSessionInURLDoesNotShowNewSession() throws Exception {
        var victim = createUser(PASSWORD);
        var leaked = anonymousSession();

        try (var held = new HeldPost("login.xhtml;jsessionid=" + leaked, null, Map.of())) {
            assertEquals(SUCCESS, login(victim));
            held.release();
            assertTrue(held.response().contains("<form"), held::response);
            assertFalse(held.response().contains(cookies().get(SESSION_COOKIE)), held::response);
        }
    }

    @Test
    void setupHeldBackInLeakedSessionGetsNoSecretOfWaitingLogin() throws Exception {
        var victim = createRequiredUser();
        var leaked = anonymousSession();

        try (var held = new HeldPost("setup", leaked, Map.of())) {
            assertEquals(SEND_FAILURE, login(victim));
            assertEquals(SETUP_PENDING, pending());
            held.release();
            assertTrue(held.response().startsWith("HTTP/1.1 200"), held::response);
            assertFalse(held.response().contains("otpauth"), held::response);
            assertTrue(post("setup", Map.of()).body().contains("otpauth"));
        }
    }

    @Test
    void setupHeldBackInStolenSessionGetsNoSecretAfterPasswordChange() throws Exception {
        login(createUser(PASSWORD));
        var stolen = cookies().get(SESSION_COOKIE);

        try (var held = new HeldPost("setup", stolen, Map.of())) {
            assertEquals("true", post("changepassword", Map.of("password", PASSWORD, "newPassword", NEW_PASSWORD)).body());
            assertNotLoggedInBy(stolen);
            held.release();
            assertTrue(held.response().startsWith("HTTP/1.1 200"), held::response);
            assertFalse(held.response().contains("otpauth"), held::response);
            assertTrue(post("setup", Map.of()).body().contains("otpauth"));
        }
    }

    @Test
    void oneOfLoginsAtSameTimeInOneSessionStays() {
        var email = createUser(PASSWORD);
        var fields = Map.of("email", email, "password", PASSWORD);

        for (var round = 0; round < LOGINS_AT_SAME_TIME; round++) {
            var session = anonymousSession();
            var browsers = Stream.generate(() -> {
                newBrowser();
                addCookie(SESSION_COOKIE, session);
                return browser();
            }).limit(2).toList();
            var logins = browsers.stream().map(browser -> CompletableFuture.supplyAsync(() -> postBy(browser, "login", fields))).toList();
            assertEquals(List.of(SUCCESS, SUCCESS), logins.stream().map(CompletableFuture::join).toList(), "Round " + round);
            assertTrue(browsers.stream().anyMatch(browser -> {
                switchTo(browser);
                return email.equals(get(WHOAMI).body());
            }), "Round " + round);
        }
    }

    @Test
    void browserIsLoggedInAfterTwoParallelLogins() throws Exception {
        var email = createUser(PASSWORD);

        try (var held = new HeldPost("login", anonymousSession(), Map.of("email", email, "password", PASSWORD))) {
            assertEquals(SUCCESS, login(email));
            assertEquals(email, whoamiBy(held.release()), held::response);
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * A POST in the given session, whose headers the server has, and whose body it gets by {@link #release()}.
     */
    private final class HeldPost implements AutoCloseable {

        private static final String NO_SESSION = "other=value";
        private static final Duration UNTIL_SERVER_WAITS_FOR_BODY = Duration.ofMillis(1500);
        private static final Duration TIMEOUT = Duration.ofSeconds(30);
        private static final Pattern NEW_SESSION = Pattern.compile("(?i)Set-Cookie: *" + SESSION_COOKIE + "=\"?([^;\"\\s]+)");

        private final Socket socket = new Socket(baseURL.getHost(), baseURL.getPort());
        private final String body;
        private String response;

        HeldPost(String path, String session, Map<String, String> fields) throws IOException, InterruptedException {
            body = Stream.concat(Stream.of(Map.entry("held", "true")), fields.entrySet().stream())
                .map(field -> field.getKey() + "=" + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
            socket.setSoTimeout((int) TIMEOUT.toMillis());
            send(
                String.join(
                    "\r\n", "POST " + baseURL.getPath() + path + " HTTP/1.1", "Host: " + baseURL.getAuthority(),
                    "Cookie: " + (session == null ? NO_SESSION : SESSION_COOKIE + "=" + session),
                    "Content-Type: application/x-www-form-urlencoded", "Content-Length: " + body.length(), "Connection: close", "", ""
                )
            );
            Thread.sleep(UNTIL_SERVER_WAITS_FOR_BODY.toMillis());
        }

        /**
         * Sends the body, awaits the response, and returns the ID of the session which it sets, or {@code null} when it sets none.
         */
        String release() throws IOException {
            send(body);
            response = new String(socket.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
            return NEW_SESSION.matcher(response).results().map(result -> result.group(1)).reduce((first, last) -> last).orElse(null);
        }

        String response() {
            return response;
        }

        private void send(String text) throws IOException {
            socket.getOutputStream().write(text.getBytes(StandardCharsets.UTF_8));
            socket.getOutputStream().flush();
        }

        @Override
        public void close() throws IOException {
            socket.close();
        }

    }

    private String anonymousSession() {
        newBrowser();
        get(LOGIN_PAGE);
        return cookies().get(SESSION_COOKIE);
    }

    private String sessionOfOtherApplication() {
        newBrowser();
        get("../" + OTHER_APPLICATION + SessionServlet.PATH);
        return cookies().get(SESSION_COOKIE);
    }

    private String pendingBy(String session) {
        newBrowser();
        addCookie(SESSION_COOKIE, session);
        return pending();
    }

    private void assertHeldBackAuthenticationIsRefused(String path) throws Exception {
        var victim = createUser(PASSWORD);
        var leaked = anonymousSession();

        try (var held = new HeldPost(path, leaked, Map.of())) {
            assertEquals(SUCCESS, login(victim));
            assertNotLoggedInBy(held.release());
            assertFalse(held.response().contains(victim), held::response);
            assertEquals(victim, post(path, Map.of()).body());
        }
    }

    /**
     * Resets the password of the user with the given email by a link, in the current browser, and returns whether it is reset.
     */
    private String reset(String email) {
        return post("reset", Map.of("token", createToken(LinkKind.PASSWORD_RESET, email), "password", NEW_PASSWORD)).body();
    }

    /**
     * Submits the page which resets the password of the user with the given email by a link, in the current browser.
     */
    private HttpResponse<String> facesReset(String email) {
        return submit("reset.xhtml?token=" + createToken(LinkKind.PASSWORD_RESET, email), Map.of("password", NEW_PASSWORD), "reset");
    }

    private String whoamiBy(String session) {
        var current = browser();
        newBrowser();
        addCookie(SESSION_COOKIE, session);
        var response = get(WHOAMI);
        switchTo(current);
        return response.statusCode() == 200 ? response.body() : null;
    }

    private void assertNotLoggedInBy(String session) {
        assertTrue(session == null || whoamiBy(session) == null, session);
    }

    private String createUser(String password) {
        var email = "user" + users.incrementAndGet() + "@example.com";
        var fields = new HashMap<>(Map.of("email", email));

        if (password != null) {
            fields.put("password", password);
        }

        assertEquals(200, post("create", fields).statusCode());
        return email;
    }

    private String setupAvailable() {
        return post("setupavailable", Map.of()).body();
    }

    private String createRequiredUser() {
        var email = createUser(PASSWORD);
        post("require", Map.of("email", email));
        return email;
    }

    /**
     * Creates a user who must have MFA, has none, and may not set it up at login.
     */
    private String createUserWithoutSetup() {
        var email = createRequiredUser();
        post("forbidsetup", Map.of("email", email));
        return email;
    }

    private MfaUser createMfaUser() {
        var email = createUser(PASSWORD);
        login(email);
        return enable(email, PASSWORD);
    }

    /**
     * Turns MFA on for the user with the given email, which is logged in by the current browser.
     */
    private MfaUser enable(String email, String password) {
        var app = scan();
        var recoveryCodes = findRecoveryCodes(post("enable", Map.of("password", password, "code", app.nextCode())).body());
        assertEquals(RECOVERY_CODES, recoveryCodes.size());
        return new MfaUser(email, app, recoveryCodes);
    }

    private AuthenticatorApp scan() {
        return new AuthenticatorApp(post("setup", Map.of()).body());
    }

    /**
     * Asserts that the given page shows the QR code of the setup, and returns the app which scanned it.
     */
    private AuthenticatorApp scan(String page) {
        var uri = post("setup", Map.of()).body();
        assertTrue(page.contains(QrCodes.toSvgPath(QrCodes.encode(uri, ErrorCorrection.M))), page);
        return new AuthenticatorApp(uri);
    }

    private String createToken(LinkKind kind, String email) {
        return tokenOf(post("createlink", Map.of("kind", kind.name(), "email", email)).body());
    }

    private HttpResponse<String> login(String email, String password, boolean rememberMe) {
        return post("login", Map.of("email", email, "password", password, "rememberMe", String.valueOf(rememberMe)));
    }

    private String login(String email) {
        return login(email, PASSWORD, false).body();
    }

    private String code(String code) {
        return post("code", Map.of("code", code)).body();
    }

    private String pending() {
        return post("pending", Map.of()).body();
    }

    private void assertLoggedIn(String email) {
        assertEquals(email, get(WHOAMI).body());
    }

    private void assertNotLoggedIn() {
        assertEquals(LOGIN_PAGE, redirectPath(get(WHOAMI)));
    }

    private static List<String> findRecoveryCodes(String body) {
        return RECOVERY_CODE.matcher(body).results().map(result -> result.group()).toList();
    }

}
