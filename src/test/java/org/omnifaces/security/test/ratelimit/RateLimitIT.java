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
package org.omnifaces.security.test.ratelimit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.ratelimit.TestUsers.ANN;
import static org.omnifaces.security.test.ratelimit.TestUsers.BEN;
import static org.omnifaces.security.test.ratelimit.TestUsers.CID;
import static org.omnifaces.security.test.ratelimit.TestUsers.DAN;
import static org.omnifaces.security.test.ratelimit.TestUsers.EVE;
import static org.omnifaces.security.test.ratelimit.TestUsers.FAY;
import static org.omnifaces.security.test.ratelimit.TestUsers.GUS;
import static org.omnifaces.security.test.ratelimit.TestUsers.HAL;
import static org.omnifaces.security.test.ratelimit.TestUsers.IVY;
import static org.omnifaces.security.test.ratelimit.TestUsers.JAY;
import static org.omnifaces.security.test.ratelimit.TestUsers.KIM;
import static org.omnifaces.security.test.ratelimit.TestUsers.LEO;
import static org.omnifaces.security.test.ratelimit.TestUsers.MIA;
import static org.omnifaces.security.test.ratelimit.TestUsers.NED;
import static org.omnifaces.security.test.ratelimit.TestUsers.OLA;
import static org.omnifaces.security.test.ratelimit.TestUsers.PASSWORD;
import static org.omnifaces.security.test.ratelimit.TestUsers.RIA;
import static org.omnifaces.security.test.ratelimit.TestUsers.SAM;
import static org.omnifaces.security.test.ratelimit.TestUsers.WRONG_PASSWORD;

import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.ProviderMock;
import org.omnifaces.security.test.mfa.AuthenticatorApp;

/**
 * The rate limits, counted in memory: per email for password logins, also by a password change, and for the sending of links, apart from each other, and per
 * client for all attempts together. Unknown emails count as well. The {@code security} bean shows the too many attempts message.
 */
public class RateLimitIT extends OmniSecurityIT {

    private static final String SUCCESS = AuthenticationStatus.SUCCESS.name();
    private static final String SEND_FAILURE = AuthenticationStatus.SEND_FAILURE.name();
    private static final String LOGIN_PAGE = "login.xhtml";
    private static final String SEND_LINK_PAGE = "sendlink.xhtml";
    private static final String LOGIN_FAILED_MESSAGE = "Login failed.";
    private static final String SENT_MESSAGE = "When the email is registered, a login link is on its way.";
    private static final String TOO_MANY_ATTEMPTS_MESSAGE = "Too many attempts. Try again later.";
    private static final String CLIENT_RATE_LIMIT = "3/PT1H";
    private static final String ONE_ATTEMPT = "1/PT1H";
    private static final String NEW_PASSWORD = "new-secret";
    private static final String NO_RECOVERY_CODES = "";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(RateLimitIT.class);
    }

    @AfterEach
    void turnClientLimitOff() {
        post("limits", Map.of("client", NO_RATE_LIMIT));
    }

    @Test
    void loginLimitPerEmailRefusesEvenRightPassword() {
        for (var i = 0; i < TestConfig.MAX_LOGINS; i++) {
            assertEquals(SEND_FAILURE, login(ANN, WRONG_PASSWORD));
        }

        assertEquals(SEND_FAILURE, login(ANN, PASSWORD));
        assertEquals(SUCCESS, login(BEN, PASSWORD));
    }

    @Test
    void loginCountsOncePerAttempt() {
        for (var i = 1; i < TestConfig.MAX_LOGINS; i++) {
            assertEquals(SEND_FAILURE, login(KIM, WRONG_PASSWORD));
        }

        assertEquals(SUCCESS, login(KIM, PASSWORD));
    }

    @Test
    void facesLoginCountsOncePerAttempt() {
        for (var i = 1; i < TestConfig.MAX_LOGINS; i++) {
            assertTrue(facesLogin(LEO, WRONG_PASSWORD).contains(LOGIN_FAILED_MESSAGE));
        }

        assertEquals(302, submit(LOGIN_PAGE, Map.of("email", LEO, "password", PASSWORD), "login").statusCode());
    }

    @Test
    void loginLimitPerEmailIgnoresCaseAndSurroundingWhitespace() {
        for (var i = 0; i < TestConfig.MAX_LOGINS; i++) {
            assertEquals(SEND_FAILURE, login("  Cid@Example.COM ", WRONG_PASSWORD));
        }

        assertEquals(SEND_FAILURE, login(CID, PASSWORD));
    }

    @Test
    void loginLimitCountsUnknownEmailAndShowsTooManyAttemptsMessage() {
        for (var i = 0; i < TestConfig.MAX_LOGINS; i++) {
            assertTrue(facesLogin("nobody@example.com", WRONG_PASSWORD).contains(LOGIN_FAILED_MESSAGE));
        }

        var body = facesLogin("nobody@example.com", WRONG_PASSWORD);
        assertTrue(body.contains(TOO_MANY_ATTEMPTS_MESSAGE), body);
    }

    @Test
    void loginLimitCountsAliasesOfMailboxTogether() {
        for (var i = 0; i < TestConfig.MAX_LOGINS; i++) {
            assertTrue(facesLogin("stranger+" + i + "@example.com", WRONG_PASSWORD).contains(LOGIN_FAILED_MESSAGE));
        }

        var body = facesLogin("stranger+other@example.com", WRONG_PASSWORD);
        assertTrue(body.contains(TOO_MANY_ATTEMPTS_MESSAGE), body);
    }

    @Test
    void loginOfVerifiedUserCountsForNoLimit() {
        post("limits", Map.of("client", ONE_ATTEMPT));
        login(BEN, PASSWORD);
        assertEquals(SEND_FAILURE, login(BEN, PASSWORD));
        assertEquals(SUCCESS, post("verified", Map.of("email", BEN)).body());
    }

    @Test
    void loginLimitLeavesLoginByMagicLink() {
        for (var i = 0; i <= TestConfig.MAX_LOGINS; i++) {
            assertEquals(SEND_FAILURE, login(DAN, WRONG_PASSWORD));
        }

        assertEquals("true", send(DAN));
        assertEquals(SUCCESS, use(tokenOf(awaitMail(DAN))));
    }

    @Test
    void passwordChangeCountsAsLogin() {
        assertEquals(SUCCESS, login(EVE, PASSWORD));

        for (var i = 1; i < TestConfig.MAX_LOGINS; i++) {
            assertEquals("false", changePassword(WRONG_PASSWORD));
        }

        assertEquals("false", changePassword(PASSWORD));
    }

    @Test
    void linkLimitPerEmailCountsApartFromOtherEmails() {
        for (var i = 0; i < TestConfig.MAX_LINKS; i++) {
            assertEquals("true", send(FAY));
        }

        assertEquals("false", send(FAY));
        assertEquals("true", send(GUS));
    }

    /**
     * Anybody can ask for a verification link, which is not mailed to a user whose email is verified already.
     */
    @Test
    void linkLimitOfOneKindLeavesOtherKinds() {
        for (var i = 0; i < TestConfig.MAX_LINKS; i++) {
            assertEquals("true", post("sendverification", Map.of("email", RIA)).body());
        }

        assertEquals("false", post("sendverification", Map.of("email", RIA)).body());
        assertEquals("true", post("sendreset", Map.of("email", RIA)).body());
        awaitMail(RIA);
        assertEquals("true", send(RIA));
        assertEquals(SUCCESS, use(tokenOf(awaitMail(RIA))));
    }

    @Test
    void linkLimitCountsSignUpOnce() {
        assertEquals("true true", signUp("pam@example.com"));

        for (var i = 1; i < TestConfig.MAX_LINKS; i++) {
            assertEquals("true false", signUp("pam@example.com"));
        }

        assertEquals("false false", signUp("pam@example.com"));
    }

    @Test
    void clientLimitRefusesSignUpWithoutStoringUser() {
        exhaustClientLimit();
        assertEquals("false false", signUp("quinn@example.com"));
    }

    @Test
    void linkLimitCountsUnknownEmailAndShowsTooManyAttemptsMessage() {
        for (var i = 0; i < TestConfig.MAX_LINKS; i++) {
            assertTrue(facesSend("nobody@example.com").contains(SENT_MESSAGE));
        }

        var body = facesSend("nobody@example.com");
        assertTrue(body.contains(TOO_MANY_ATTEMPTS_MESSAGE), body);
    }

    @Test
    void linkLimitCountsApartFromLoginLimit() {
        for (var i = 0; i <= TestConfig.MAX_LOGINS; i++) {
            assertEquals(SEND_FAILURE, login(HAL, WRONG_PASSWORD));
        }

        assertEquals("true", send(HAL));
    }

    @Test
    void clientLimitCountsLoginsSendsAndUsesTogetherAndLeavesRefusedLinkUsable() {
        assertEquals("true", send(JAY));
        var token = tokenOf(awaitMail(JAY));
        post("limits", Map.of("client", CLIENT_RATE_LIMIT));

        assertEquals(SEND_FAILURE, login(IVY, WRONG_PASSWORD));
        assertEquals("true", send(IVY));
        assertEquals(SUCCESS, login(IVY, PASSWORD));

        assertEquals(SEND_FAILURE, login(JAY, PASSWORD));
        assertEquals("false", send(JAY));
        assertEquals(SEND_FAILURE, use(token));

        post("limits", Map.of("client", NO_RATE_LIMIT));
        assertEquals(SUCCESS, use(token));
    }

    @Test
    void clientLimitRefusesPasswordResetAndLeavesLinkUsable() {
        assertEquals("true", post("sendreset", Map.of("email", MIA)).body());
        var token = tokenOf(awaitMail(MIA));
        post("limits", Map.of("client", ONE_ATTEMPT));
        assertEquals(SEND_FAILURE, login(MIA, WRONG_PASSWORD));
        assertEquals("false", reset(token));

        post("limits", Map.of("client", NO_RATE_LIMIT));
        assertEquals(SEND_FAILURE, login(MIA, NEW_PASSWORD));
        assertEquals("true", reset(token));
        assertEquals(SUCCESS, login(MIA, NEW_PASSWORD));
    }

    @Test
    void loginLimitCountsWrongPasswordsWhenTurningMfaOn() {
        assertEquals(SUCCESS, login(NED, PASSWORD));
        var code = scan().nextCode();

        for (var i = 1; i < TestConfig.MAX_LOGINS; i++) {
            assertEquals(NO_RECOVERY_CODES, enable(WRONG_PASSWORD, code));
        }

        assertEquals(NO_RECOVERY_CODES, enable(PASSWORD, code));
        assertEquals(SEND_FAILURE, login(NED, PASSWORD));
    }

    @Test
    void clientLimitRefusesCodes() {
        assertEquals("true", send(OLA));
        assertEquals(SUCCESS, use(tokenOf(awaitMail(OLA))));
        var app = scan();
        var code = app.nextCode();
        exhaustClientLimit();
        assertEquals(NO_RECOVERY_CODES, enable(PASSWORD, code));
        turnClientLimitOff();
        var recoveryCode = enable(PASSWORD, code).split(",")[0];
        assertNotEquals(NO_RECOVERY_CODES, recoveryCode);

        newBrowser();
        assertEquals("true", send(OLA));
        assertEquals(SEND_FAILURE, use(tokenOf(awaitMail(OLA))));
        code = app.nextCode();
        exhaustClientLimit();
        assertEquals(SEND_FAILURE, code(code));
        turnClientLimitOff();
        assertEquals(SUCCESS, code(code));

        exhaustClientLimit();
        assertEquals("false", post("disable", Map.of("code", recoveryCode)).body());
        turnClientLimitOff();
        assertEquals("true", post("disable", Map.of("code", recoveryCode)).body());
    }

    @Test
    void clientLimitRefusesCallbackOfProvider() {
        try (var mock = new ProviderMock()) {
            var claims = "{\"sub\":\"1\",\"email\":\"pia@example.com\",\"email_verified\":true}";
            var callback = mock.logIn(provider(), claims);
            exhaustClientLimit();
            assertEquals("/" + LOGIN_PAGE, redirectPath(get(callback)));
            var body = get(LOGIN_PAGE).body();
            assertTrue(body.contains(TOO_MANY_ATTEMPTS_MESSAGE), body);

            turnClientLimitOff();
            assertEquals("/", redirectPath(get(mock.logIn(provider(), claims))));
        }
    }

    @Test
    void messageOfServletTellsOutcomeOfLastAction() {
        assertEquals(SEND_FAILURE + " error: Login failed.", postForMessage("login", Map.of("email", SAM, "password", WRONG_PASSWORD)));
        assertEquals(SUCCESS + " none", postForMessage("login", Map.of("email", SAM, "password", PASSWORD)));
        assertEquals("true info: Your password is changed.", postForMessage("changepassword", Map.of("current", PASSWORD, "password", NEW_PASSWORD)));
        assertEquals("true info: " + SENT_MESSAGE, postForMessage("send", Map.of("email", SAM)));
        awaitMail(SAM);
        assertEquals("true info: When the email is registered, a password reset link is on its way.", postForMessage("sendreset", Map.of("email", SAM)));
        var token = tokenOf(awaitMail(SAM));
        assertEquals("true info: Your password is reset.", postForMessage("reset", Map.of("token", token, "password", PASSWORD)));
        assertEquals("false none", postForMessage("reset", Map.of("token", token, "password", PASSWORD)));
        assertEquals(SEND_FAILURE + " error: Login failed.", postForMessage("use", Map.of("token", token)));
        assertEquals("true true none", postForMessage("signup", Map.of("email", "tom@example.com", "password", PASSWORD)));
    }

    @Test
    void messageOfServletTellsRefusalByRateLimit() {
        var refused = " error: " + TOO_MANY_ATTEMPTS_MESSAGE;
        exhaustClientLimit();
        assertEquals(SEND_FAILURE + refused, postForMessage("login", Map.of("email", BEN, "password", PASSWORD)));
        assertEquals("false" + refused, postForMessage("send", Map.of("email", SAM)));
        assertEquals("false" + refused, postForMessage("reset", Map.of("token", "unknown", "password", NEW_PASSWORD)));
        assertEquals("false false" + refused, postForMessage("signup", Map.of("email", "una@example.com", "password", PASSWORD)));
    }

    /**
     * Sets a client limit of one and uses it up by a link for an unknown email.
     */
    private void exhaustClientLimit() {
        post("limits", Map.of("client", ONE_ATTEMPT));
        send("unknown@example.com");
    }

    private String provider() {
        return post("provider", Map.of()).body();
    }

    private AuthenticatorApp scan() {
        return new AuthenticatorApp(post("setup", Map.of()).body());
    }

    private String enable(String current, String code) {
        return post("enable", Map.of("current", current, "code", code)).body();
    }

    private String code(String code) {
        return post("code", Map.of("code", code)).body();
    }

    /**
     * Signs up, and returns whether the rate limits let it through and whether the user was stored.
     */
    private String signUp(String email) {
        return post("signup", Map.of("email", email, "password", PASSWORD)).body();
    }

    private String login(String email, String password) {
        return post("login", Map.of("email", email, "password", password)).body();
    }

    private String facesLogin(String email, String password) {
        return submit(LOGIN_PAGE, Map.of("email", email, "password", password), "login").body();
    }

    private String send(String email) {
        return post("send", Map.of("email", email)).body();
    }

    private String facesSend(String email) {
        return submit(SEND_LINK_PAGE, Map.of("email", email), "sendMagicLink").body();
    }

    private String use(String token) {
        return post("use", Map.of("token", token)).body();
    }

    private String changePassword(String current) {
        return post("changepassword", Map.of("current", current, "password", NEW_PASSWORD)).body();
    }

    private String reset(String token) {
        return post("reset", Map.of("token", token, "password", NEW_PASSWORD)).body();
    }

}
