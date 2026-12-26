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
package org.omnifaces.security.test.mfapage;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.mfapage.AccountServlet.NONE;
import static org.omnifaces.security.test.mfapage.AccountServlet.PASSWORD;
import static org.omnifaces.security.test.mfapage.AccountServlet.REFUSED;

import java.net.http.HttpResponse;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.magiclink.TestMailer;
import org.omnifaces.security.test.mfa.AuthenticatorApp;

/**
 * Without Faces, a login which needs a code goes to the configured MFA page, also when a magic link logs in by itself, and from there to the page which needed
 * login. When the token store fails halfway, turning MFA on leaves it off, and replacing the recovery codes leaves the old ones. When the application
 * implements only a part of MFA, turning it on leaves it off as well. A password change during a login ends the session of that login.
 */
public class MfaPageIT extends OmniSecurityIT {

    private static final String LOGIN_PAGE = "/login";
    private static final String CODE_PAGE = "/code";
    private static final String OTHER_PAGE = "/user/other";
    private static final String LANDING_PAGE = "/user/whoami";
    private static final int ERROR = 500;
    private static final String OTHER_TOTP_SECRET_KEY = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA=";
    private static final int RECOVERY_CODES = 10;

    private final AtomicInteger users = new AtomicInteger();

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(MfaPageIT.class).addClass(TestMailer.class);
    }

    @AfterEach
    void restoreApplication() {
        setTotpKey(TOTP_SECRET_KEY);
        setMissing(HalfMfaUserService.Part.NONE);
    }

    @Test
    void loginGoesToMfaPageAndThenToPageWhichNeededLogin() {
        var email = createUser();
        login(email);
        var app = scan();
        enable(app.nextCode());
        newBrowser();
        get(OTHER_PAGE);
        assertEquals(CODE_PAGE, redirectPath(login(email)));
        assertEquals(REFUSED, post(CODE_PAGE, Map.of("code", "000000")).body());
        assertEquals(OTHER_PAGE, redirectPath(post(CODE_PAGE, Map.of("code", app.nextCode()))));
        assertEquals(OTHER_PAGE + " " + email, get(OTHER_PAGE).body());
    }

    @Test
    void magicLinkWhichLogsInByItselfGoesToMfaPage() {
        var email = createUser();
        login(email);
        var app = scan();
        enable(app.nextCode());
        newBrowser();
        var token = createToken(LinkKind.MAGIC_LINK, email);
        assertEquals(CODE_PAGE, redirectPath(get("open?" + TOKEN_PARAMETER + token)));
        assertEquals(LOGIN_PAGE, redirectPath(get(LANDING_PAGE)));
        assertEquals(LANDING_PAGE, redirectPath(post(CODE_PAGE, Map.of("code", app.nextCode()))));
    }

    @Test
    void facesPasswordResetWhichLogsInGoesToMfaPage() {
        var email = createUser();
        login(email);
        var app = scan();
        enable(app.nextCode());
        newBrowser();
        var token = createToken(LinkKind.PASSWORD_RESET, email);
        assertEquals(CODE_PAGE, redirectPath(submit("reset.xhtml?" + TOKEN_PARAMETER + token, Map.of(), "reset")));
        assertEquals(LOGIN_PAGE, redirectPath(get(LANDING_PAGE)));
        assertEquals(LANDING_PAGE, redirectPath(post(CODE_PAGE, Map.of("code", app.nextCode()))));
    }

    @Test
    void emailVerificationWhichLogsInKeepsLoginOfItsUser() {
        var email = createUser();
        login(email);
        enable(scan().nextCode());
        assertEquals("true", verify(email));
        assertEquals(LANDING_PAGE + " " + email, get(LANDING_PAGE).body());
    }

    @Test
    void emailVerificationWhichLogsInReplacesLoginOfOtherUser() {
        var email = createUser();
        login(createUser());
        assertEquals("true", verify(email));
        assertEquals(LANDING_PAGE + " " + email, get(LANDING_PAGE).body());
    }

    @Test
    void passwordResetSucceedsWhenSetupNeedsVerifiedEmail() {
        var email = createUser();
        post("require", Map.of("email", email));
        post("unverify", Map.of("email", email));
        setMissing(HalfMfaUserService.Part.MARK_EMAIL_VERIFIED);
        assertEquals(LOGIN_PAGE, redirectPath(submit("reset.xhtml?" + TOKEN_PARAMETER + createToken(LinkKind.PASSWORD_RESET, email), Map.of(), "reset")));
        assertEquals(LOGIN_PAGE, redirectPath(get(LANDING_PAGE)));
    }

    @Test
    void mfaStaysOffWhenStoringRecoveryCodesFails() {
        assertMfaStaysOffWhenStoringRecoveryCodesFails(false);
    }

    @Test
    void mfaStaysOffWhenStoringRecoveryCodesFailsByCheckedException() {
        assertMfaStaysOffWhenStoringRecoveryCodesFails(true);
    }

    private void assertMfaStaysOffWhenStoringRecoveryCodesFails(boolean checked) {
        var email = createUser();
        login(email);
        var code = scan().nextCode();
        failOnce(SecurityTokenType.RECOVERY_CODE, checked);
        assertEquals(ERROR, enable(code).statusCode());
        assertEquals(LANDING_PAGE + " " + email, get(LANDING_PAGE).body());
        assertEquals(RECOVERY_CODES, enable(code).body().split(",").length);
    }

    @Test
    void mfaIsOnWhenLoginAfterSetupFails() {
        var email = createUser();
        post("require", Map.of("email", email));
        assertEquals(CODE_PAGE, redirectPath(loginAndRememberMe(email)));
        var app = scan();
        failOnce(SecurityTokenType.REMEMBER_ME, false);
        var enabled = enable(app.nextCode());

        if (!"glassfish".equals(System.getProperty("it.server"))) { // It answers with an error page when a store throws within the login.
            assertEquals(RECOVERY_CODES, enabled.body().split(",").length, enabled.body());
        }

        assertEquals(LOGIN_PAGE, redirectPath(get(LANDING_PAGE)));
        newBrowser();
        assertEquals(CODE_PAGE, redirectPath(login(email)));
        assertEquals(LANDING_PAGE, redirectPath(post(CODE_PAGE, Map.of("code", app.nextCode()))));
    }

    @Test
    void oldRecoveryCodesStayWhenStoringNewOnesFails() {
        assertOldRecoveryCodesStayWhenStoringNewOnesFails(false);
    }

    @Test
    void oldRecoveryCodesStayWhenStoringNewOnesFailsByCheckedException() {
        assertOldRecoveryCodesStayWhenStoringNewOnesFails(true);
    }

    private void assertOldRecoveryCodesStayWhenStoringNewOnesFails(boolean checked) {
        var email = createUser();
        login(email);
        var app = scan();
        var recoveryCodes = enable(app.nextCode()).body().split(",");
        failOnce(SecurityTokenType.RECOVERY_CODE, checked);
        assertEquals(ERROR, post("recoverycodes", Map.of("code", recoveryCodes[0])).statusCode());
        newBrowser();
        login(email);
        assertEquals(LANDING_PAGE, redirectPath(post(CODE_PAGE, Map.of("code", recoveryCodes[1]))));
    }

    @Test
    void storeGetsSecretEncrypted() {
        var email = createUser();
        login(email);
        var uri = post("setup", Map.of()).body();
        var secret = uri.replaceAll(".*[?&]secret=([A-Z2-7]+).*", "$1");
        enable(new AuthenticatorApp(uri).nextCode());
        var stored = post("storedsecret", Map.of("email", email)).body();
        assertTrue(stored.startsWith("v1.") && !stored.contains(secret), stored);
    }

    @Test
    void mfaCannotBeTurnedOnWithoutKey() {
        var email = createUser();
        login(email);
        var code = scan().nextCode();
        setTotpKey("");
        assertEquals(ERROR, post("setup", Map.of()).statusCode());
        assertEquals(ERROR, enable(code).statusCode());
        setTotpKey(TOTP_SECRET_KEY);
        assertEquals(RECOVERY_CODES, enable(code).body().split(",").length);
    }

    @Test
    void mfaStaysOffWhenUserDoesNotReturnSecretAsIs() {
        assertMfaStaysOffWithout(HalfMfaUserService.Part.SECRET_AS_IS);
    }

    @Test
    void mfaStaysOffWhenTimeStepCannotBeUpdated() {
        assertMfaStaysOffWithout(HalfMfaUserService.Part.UPDATE_TOTP_TIME_STEP);
    }

    private void assertMfaStaysOffWithout(HalfMfaUserService.Part part) {
        var email = createUser();
        login(email);
        var code = scan().nextCode();
        setMissing(part);
        assertEquals(ERROR, enable(code).statusCode());
        setMissing(HalfMfaUserService.Part.NONE);
        assertEquals(LANDING_PAGE + " " + email, get(LANDING_PAGE).body());
        assertEquals(RECOVERY_CODES, enable(code).body().split(",").length);
    }

    @Test
    void pageWithoutUserToSetUpNeedsNoKey() {
        setTotpKey("");
        assertEquals(NONE, post("setup", Map.of()).body());
    }

    @Test
    void onlyRecoveryCodesWorkWithAnotherKey() {
        var email = createUser();
        login(email);
        var app = scan();
        var recoveryCodes = enable(app.nextCode()).body().split(",");
        newBrowser();
        login(email);
        setTotpKey(OTHER_TOTP_SECRET_KEY);
        assertEquals(ERROR, post(CODE_PAGE, Map.of("code", app.nextCode())).statusCode());
        assertEquals(LANDING_PAGE, redirectPath(post(CODE_PAGE, Map.of("code", recoveryCodes[0]))));
    }

    @Test
    void passwordChangeDuringLoginEndsItsSession() {
        var email = createUser();
        post("changepasswordonce", Map.of());
        loginAndRememberMe(email);
        assertTrue(cookies().containsKey(REMEMBER_ME_COOKIE));
        removeCookie(REMEMBER_ME_COOKIE);
        assertEquals(LOGIN_PAGE, redirectPath(get(LANDING_PAGE)));
    }

    @Test
    void passwordChangeDuringLoginByRememberMeCookieEndsItsSession() {
        var email = createUser();
        loginAndRememberMe(email);
        post("changepasswordonce", Map.of());
        expireSession();
        assertEquals(LANDING_PAGE + " " + email, get(LANDING_PAGE).body());
        removeCookie(REMEMBER_ME_COOKIE);
        assertEquals(LOGIN_PAGE, redirectPath(get(LANDING_PAGE)));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private void setTotpKey(String value) {
        post("totpkey", Map.of("value", value));
    }

    /**
     * Verifies the email of the user with the given email again, by a link in the current browser, and returns whether it is verified.
     */
    private String verify(String email) {
        post("unverify", Map.of("email", email));
        return post("verify", Map.of("token", createToken(LinkKind.EMAIL_VERIFICATION, email))).body();
    }

    private String createToken(LinkKind kind, String email) {
        return tokenOf(post("createlink", Map.of("email", email, "kind", kind.name())).body());
    }

    private void setMissing(HalfMfaUserService.Part part) {
        post("missing", Map.of("part", part.name()));
    }

    private String createUser() {
        var email = "user" + users.incrementAndGet() + "@example.com";
        post("create", Map.of("email", email));
        return email;
    }

    private HttpResponse<String> login(String email) {
        return post("login", Map.of("email", email, "password", PASSWORD));
    }

    private HttpResponse<String> loginAndRememberMe(String email) {
        return post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", "true"));
    }

    private AuthenticatorApp scan() {
        return new AuthenticatorApp(post("setup", Map.of()).body());
    }

    private void failOnce(SecurityTokenType type, boolean checked) {
        post("failonce", Map.of("type", type.name(), "checked", String.valueOf(checked)));
    }

    private HttpResponse<String> enable(String code) {
        return post("enable", Map.of("code", code));
    }

}
