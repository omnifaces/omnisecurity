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

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.rememberme.TestUsers.ALICE;
import static org.omnifaces.security.test.rememberme.TestUsers.PASSWORD;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpClient.Version;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.regex.Pattern;
import java.util.stream.IntStream;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.app.TokensServlet;
import org.omnifaces.security.test.password.LoginForm;

/**
 * A login with remember me sets a cookie which logs in again, with the groups of the user, when the session expired, by the token store of the application,
 * which holds only the hash of the token. Each login by cookie rotates the token: it sets a new cookie, and the old token logs in for a short grace period,
 * without rotating again, for requests which were sent with it at the same time. After that, the old token is taken as stolen, and revokes all tokens of the
 * user. The new token expires when the old one would; only a login by password starts the max age again. Logout deletes the token and the cookie; forgetting
 * remember me deletes the tokens of all devices. An expired or unknown token does not log in.
 */
public class RememberMeIT extends OmniSecurityIT {

    private static final String WHOAMI = "user/whoami";
    private static final String ALICE_IN_ROLE = ALICE + " true";
    private static final String TOKENS = "tokens";
    private static final String UNLOAD = "?omnifaces.event=unload";
    private static final String DEVICES_PAGE = "devices.xhtml";
    private static final long MAX_AGE_TOLERANCE_SECONDS = 60;
    private static final String PAST_GRACE = "PT1H";
    private static final String ONE_DAY = "P1D";
    private static final Duration REMAINING = Duration.ofSeconds(8);
    private static final int PARALLEL_REQUESTS = 5;
    private static final Pattern PATH = Pattern.compile("path=([^;]+)");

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
    void sessionCookieIsHttpOnly() {
        var cookie = setCookie(login(false), SESSION_COOKIE);
        assertTrue(cookie.contains("httponly"), cookie);
    }

    @Test
    void sessionOfCookieLoginEndsWithToken() throws InterruptedException {
        login(true);
        post(TOKENS, Map.of(TokensServlet.AGE_REMEMBER_ME, Duration.ofSeconds(TestConfig.MAX_AGE_SECONDS).minus(REMAINING).toString()));
        var expires = expires(cookies().get(REMEMBER_ME_COOKIE));
        expireSession();
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        Thread.sleep(Duration.between(Instant.now(), expires).plusSeconds(1).toMillis());
        assertEquals(302, get(WHOAMI).statusCode());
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
        expireSession();
        var response = get(WHOAMI);
        assertEquals(ALICE_IN_ROLE, response.body());
        assertTrue(response.headers().allValues("Cache-Control").toString().contains("no-store"), response.headers()::toString);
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
        expireSession();
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        var tokens = tokens();
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(true).body());
        var newToken = cookies().get(REMEMBER_ME_COOKIE);
        assertNotEquals(oldToken, newToken);
        assertEquals(tokens, tokens());
        expireSession();
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertNotLoggedInBy(oldToken);
    }

    @Test
    void cookieLoginRotatesTokenBySameCookie() {
        var loginCookie = setCookie(login(true), REMEMBER_ME_COOKIE);
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        expireSession();
        var response = get(WHOAMI);
        assertEquals(ALICE_IN_ROLE, response.body());
        var cookie = setCookie(response, REMEMBER_ME_COOKIE);
        assertTrue(cookie.contains("httponly"), cookie);
        assertFalse(cookie.contains("secure"), cookie);
        assertEquals(TestConfig.MAX_AGE_SECONDS, maxAgeSeconds(cookie), MAX_AGE_TOLERANCE_SECONDS, cookie);
        assertEquals(path(loginCookie), path(cookie), cookie);
        var newToken = cookies().get(REMEMBER_ME_COOKIE);
        assertNotEquals(oldToken, newToken);
        expireSession();
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertNotEquals(newToken, cookies().get(REMEMBER_ME_COOKIE));
    }

    @Test
    void cookieLoginKeepsExpiryOfToken() {
        login(true);
        post(TOKENS, Map.of(TokensServlet.AGE_REMEMBER_ME, ONE_DAY));
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        var expires = expires(oldToken);
        expireSession();
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        var newToken = cookies().get(REMEMBER_ME_COOKIE);
        assertNotEquals(oldToken, newToken);
        assertEquals(expires, expires(newToken));
    }

    @Test
    void passwordLoginInRequestWithCookieStartsMaxAgeAgain() {
        login(true);
        post(TOKENS, Map.of(TokensServlet.AGE_REMEMBER_ME, ONE_DAY));
        expireSession();
        assertEquals(AuthenticationStatus.SUCCESS.name(), login(true).body());
        var remaining = Duration.between(Instant.now(), expires(cookies().get(REMEMBER_ME_COOKIE)));
        assertEquals(TestConfig.MAX_AGE_SECONDS, remaining.toSeconds(), MAX_AGE_TOLERANCE_SECONDS);
    }

    @Test
    void requestInSessionDoesNotRotateToken() {
        login(true);
        expireSession();
        get(WHOAMI);
        var tokens = tokens();
        var response = get(WHOAMI);
        assertEquals(ALICE_IN_ROLE, response.body());
        assertNoRememberMeCookie(response);
        assertEquals(tokens, tokens());
    }

    @Test
    void oldTokenLogsInWithinGraceWithoutRotating() {
        login(true);
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        expireSession();
        get(WHOAMI);
        var tokens = tokens();
        newBrowser();
        addCookie(REMEMBER_ME_COOKIE, oldToken);
        var response = get(WHOAMI);
        assertEquals(ALICE_IN_ROLE, response.body());
        assertNoRememberMeCookie(response);
        assertEquals(tokens, tokens());
    }

    @Test
    void parallelCookieLoginsRotateOnce() {
        login(true);
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        var tokens = tokens();
        var client = HttpClient.newBuilder().version(Version.HTTP_1_1).build();
        var request = HttpRequest.newBuilder(URI.create(baseURL + WHOAMI)).header("Cookie", REMEMBER_ME_COOKIE + "=" + oldToken).build();
        var responses = IntStream.range(0, PARALLEL_REQUESTS).mapToObj(i -> client.sendAsync(request, BodyHandlers.ofString())).toList().stream()
            .map(CompletableFuture::join).toList();
        responses.forEach(response -> assertEquals(ALICE_IN_ROLE, response.body()));
        assertEquals(1, responses.stream().filter(response -> setsCookie(response, REMEMBER_ME_COOKIE)).count());
        assertEquals(tokens + 1, tokens());
    }

    @Test
    void unloadOfOmniFacesViewLogsInBySessionButNotByCookie() {
        login(true);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI + UNLOAD).body());
        var token = cookies().get(REMEMBER_ME_COOKIE);
        expireSession();
        var restricted = post(WHOAMI + UNLOAD, Map.of());
        assertEquals(401, restricted.statusCode());
        assertNoRememberMeCookie(restricted);
        assertNoRememberMeCookie(get(TOKENS + UNLOAD));
        assertNoRememberMeCookie(get(TOKENS, "OmniFaces-Event", "unload"));
        assertEquals(token, cookies().get(REMEMBER_ME_COOKIE));
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertNotEquals(token, cookies().get(REMEMBER_ME_COOKIE));
    }

    @Test
    void oldTokenAfterGraceRevokesAllTokensOfUser() {
        login(true);
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        expireSession();
        get(WHOAMI);
        var newToken = cookies().get(REMEMBER_ME_COOKIE);
        newBrowser();
        login(true);
        var otherDeviceToken = cookies().get(REMEMBER_ME_COOKIE);
        post(TOKENS, Map.of(TokensServlet.AGE_ROTATED, PAST_GRACE));
        assertNotLoggedInBy(oldToken);
        assertEquals(0, tokens());
        assertNotLoggedInBy(newToken);
        assertNotLoggedInBy(otherDeviceToken);
    }

    @Test
    void logoutWithTokenWhichThiefRotatedEndsRememberMeOfThief() {
        login(true);
        var victim = browser();
        var stolen = cookies().get(REMEMBER_ME_COOKIE);
        newBrowser();
        addCookie(REMEMBER_ME_COOKIE, stolen);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        var tokenOfThief = cookies().get(REMEMBER_ME_COOKIE);
        assertNotEquals(stolen, tokenOfThief);
        switchTo(victim);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertRemovesCookie(post("logout", Map.of()), REMEMBER_ME_COOKIE);
        assertEquals(0, tokens());
        assertNotLoggedInBy(tokenOfThief);
    }

    @Test
    void logoutAfterRotationDeletesNewToken() {
        login(true);
        expireSession();
        get(WHOAMI);
        var newToken = cookies().get(REMEMBER_ME_COOKIE);
        assertRemovesCookie(post("logout", Map.of()), REMEMBER_ME_COOKIE);
        assertNotLoggedInBy(newToken);
    }

    @Test
    void logoutInRequestWhichRotatesDeletesNewToken() {
        var tokens = tokens();
        login(true);
        expireSession();
        assertRemovesCookie(post("logout", Map.of()), REMEMBER_ME_COOKIE);
        assertEquals(tokens, tokens());
    }

    @Test
    void logoutInRequestWhichLoggedInWithRememberMeDeletesNewToken() {
        var tokens = tokens();
        var response = post("login", Map.of("email", ALICE, "password", PASSWORD, "rememberMe", "true", "logout", "true"));
        assertEquals(AuthenticationStatus.SUCCESS.name(), response.body());
        var token = cookies().get(REMEMBER_ME_COOKIE);
        assertNotNull(token);
        assertEquals(tokens, tokens());
        assertNotLoggedInBy(token);
    }

    @Test
    void forgetRememberMeDeletesRotatedTokens() {
        login(true);
        var oldToken = cookies().get(REMEMBER_ME_COOKIE);
        expireSession();
        get(WHOAMI);
        post("forget", Map.of("email", ALICE));
        assertEquals(0, tokens());
        assertNotLoggedInBy(oldToken);
    }

    @Test
    void passwordLoginInRequestWhichRotatesCookieVerifiesPassword() {
        login(true);
        expireSession();
        var response = post("login", Map.of("email", ALICE, "password", "wrong", "rememberMe", "true"));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), response.body());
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
    void facesForgetRememberMeDeletesTokensOfAllDevicesAndKeepsSession() {
        login(true);
        var firstToken = cookies().get(REMEMBER_ME_COOKIE);
        newBrowser();
        login(true);
        var secondToken = cookies().get(REMEMBER_ME_COOKIE);
        var body = submit(DEVICES_PAGE, Map.of(), "forget").body();
        assertTrue(body.contains("All your devices are forgotten."), body);
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
        assertEquals(0, tokens());
        assertNotLoggedInBy(firstToken);
        assertNotLoggedInBy(secondToken);
    }

    @Test
    void facesForgetRememberMeNeedsLoggedInUser() {
        login(true);
        var tokens = tokens();
        newBrowser();
        assertEquals(500, submit(DEVICES_PAGE, Map.of(), "forget").statusCode());
        assertEquals(tokens, tokens());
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
        expireSession();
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

    private static void assertNoRememberMeCookie(HttpResponse<String> response) {
        assertFalse(setsCookie(response, REMEMBER_ME_COOKIE), response.headers().map()::toString);
    }

    private static String path(String setCookie) {
        var path = PATH.matcher(setCookie);
        assertTrue(path.find(), setCookie);
        return path.group(1);
    }

    private Instant expires(String token) {
        return Instant.parse(get(TOKENS + "?" + TokensServlet.EXPIRES + "=" + URLEncoder.encode(sha256(token), UTF_8)).body());
    }

    private long tokens() {
        return Long.parseLong(get(TOKENS).body());
    }

}
