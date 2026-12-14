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
package org.omnifaces.security.test.rememberme;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.rememberme.TestUsers.ALICE;
import static org.omnifaces.security.test.rememberme.TestUsers.PASSWORD;

import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.password.LoginForm;

/**
 * A login with remember me sets a cookie which logs in again, with the groups of the user, when the session expired, by the token store of the application,
 * which holds only the hash of the token. Logout deletes the token and the cookie; forgetting remember me deletes the tokens of all devices. An expired or
 * unknown token does not log in.
 */
public class RememberMeIT extends OmniSecurityIT {

    private static final String WHOAMI = "user/whoami";
    private static final String ALICE_IN_ROLE = ALICE + " true";
    private static final String TOKENS = "tokens";
    private static final long MAX_AGE_TOLERANCE_SECONDS = 60;

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(RememberMeIT.class).addClass(LoginForm.class);
    }

    @Test
    void loginWithRememberMeSetsHttpOnlyCookie() {
        var tokens = tokens();
        var response = login(true);
        assertEquals(AuthenticationStatus.SUCCESS.name(), response.body());
        var cookie = setCookie(response, REMEMBER_ME_COOKIE);
        assertTrue(cookie.contains("httponly"), cookie);
        assertEquals(TestConfig.MAX_AGE_SECONDS, maxAgeSeconds(cookie), MAX_AGE_TOLERANCE_SECONDS, cookie);
        assertFalse(cookie.contains("secure"), cookie);
        assertEquals(tokens + 1, tokens());
    }

    @Test
    void loginWithoutRememberMeSetsNoCookie() {
        var tokens = tokens();
        login(false);
        assertFalse(cookies().containsKey(REMEMBER_ME_COOKIE));
        assertEquals(tokens, tokens());
    }

    @Test
    void storeHoldsOnlyHashOfToken() {
        login(true);
        var token = cookies().get(REMEMBER_ME_COOKIE);
        var hashes = Arrays.asList(get(TOKENS + "?" + TokensServlet.HASHES).body().split(","));
        assertTrue(hashes.contains(sha256(token)), hashes::toString);
        assertFalse(hashes.contains(token), hashes::toString);
    }

    @Test
    void rememberMeLogsInAgainWithGroupsWhenSessionExpired() {
        login(true);
        removeCookie(SESSION_COOKIE);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
    }

    @Test
    void rememberMeLoginChangesSessionId() {
        login(true);
        var token = cookies().get(REMEMBER_ME_COOKIE);
        newBrowser();
        get("login.xhtml");
        var sessionId = cookies().get(SESSION_COOKIE);
        assertNotNull(sessionId);
        addCookie(REMEMBER_ME_COOKIE, token);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertNotEquals(sessionId, cookies().get(SESSION_COOKIE));
    }

    @Test
    void loginAgainWhileLoggedInByCookieReplacesToken() {
        login(true);
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        removeCookie(SESSION_COOKIE);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        var tokens = tokens();
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(true).body());
        var newToken = cookies().get(REMEMBER_ME_COOKIE);
        assertNotEquals(oldToken, newToken);
        assertEquals(tokens, tokens());
        removeCookie(SESSION_COOKIE);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertNotLoggedInBy(oldToken);
    }

    @Test
    void rememberMeLoginDeletesExpiredTokensOfUser() {
        login(true);
        post(TOKENS, Map.of());
        newBrowser();
        login(true);
        assertEquals("1", get(TOKENS + "?" + TokensServlet.ALL).body());
    }

    @Test
    void logoutDeletesTokenAndCookie() {
        var tokens = tokens();
        login(true);
        var token = cookies().get(REMEMBER_ME_COOKIE);
        assertRemovesCookie(post("logout", Map.of()), REMEMBER_ME_COOKIE);
        assertEquals(tokens, tokens());
        assertNotLoggedInBy(token);
    }

    @Test
    void forgetRememberMeDeletesTokensOfAllDevicesAndKeepsSession() {
        login(true);
        var firstToken = cookies().get(REMEMBER_ME_COOKIE);
        newBrowser();
        login(true);
        var secondToken = cookies().get(REMEMBER_ME_COOKIE);
        post("forget", Map.of("email", ALICE));
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertEquals(0, tokens());
        assertNotLoggedInBy(firstToken);
        assertNotLoggedInBy(secondToken);
    }

    @Test
    void expiredTokenDoesNotLogIn() {
        login(true);
        var token = cookies().get(REMEMBER_ME_COOKIE);
        post(TOKENS, Map.of());
        assertNotLoggedInBy(token);
    }

    @Test
    void unknownTokenDoesNotLogIn() {
        assertNotLoggedInBy("unknown");
    }

    @Test
    void facesLoginWithRememberMeCheckboxSetsCookie() {
        assertEquals(302, submit("login.xhtml", Map.of("email", ALICE, "password", PASSWORD, "rememberMe", "true"), "login").statusCode());
        assertTrue(cookies().containsKey(REMEMBER_ME_COOKIE));
        removeCookie(SESSION_COOKIE);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
    }

    private HttpResponse<String> login(boolean rememberMe) {
        return post("login", Map.of("email", ALICE, "password", PASSWORD, "rememberMe", String.valueOf(rememberMe)));
    }

    private void assertNotLoggedInBy(String token) {
        newBrowser();
        addCookie(REMEMBER_ME_COOKIE, token);
        var response = get(WHOAMI);
        assertEquals(302, response.statusCode());
        assertRemovesCookie(response, REMEMBER_ME_COOKIE);
    }

    private long tokens() {
        return Long.parseLong(get(TOKENS).body());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String sha256(String token) {
        try {
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(token.getBytes(US_ASCII)));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

}
