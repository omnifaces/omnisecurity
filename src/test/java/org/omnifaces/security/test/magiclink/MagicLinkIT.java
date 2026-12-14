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
package org.omnifaces.security.test.magiclink;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.magiclink.TestUsers.ALICE;
import static org.omnifaces.security.test.magiclink.TestUsers.PASSWORD;

import java.net.URI;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.app.TokensServlet;

/**
 * A magic link, confirmed by the user: the link renders {@link TestConfig#MAGIC_LINK_PAGE}, whose button logs in by the token. A token works once, within its
 * max age, only as magic link, and only the last link of a user works.
 */
public class MagicLinkIT extends OmniSecurityIT {

    private static final String TOKEN_PARAMETER = "token=";
    private static final String MAGIC_LINK_PAGE = TestConfig.MAGIC_LINK_PAGE.substring(1);
    private static final String WHOAMI = "user/whoami";
    private static final String ALICE_IN_ROLE = ALICE + " " + true;
    private static final String TOKENS = "tokens";
    private static final String SEND_LINK_PAGE = "sendlink.xhtml";
    private static final String MAILBOX = "mailbox?email=";
    private static final String SENT_MESSAGE = "When the email is registered, a login link is on its way.";
    private static final String UNKNOWN = "nobody@example.com";
    private static final Duration MAIL_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration MAIL_POLL = Duration.ofMillis(100);

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(MagicLinkIT.class);
    }

    @Test
    void linkPointsToMagicLinkPageOnBaseURL() {
        var link = createLink(ALICE);
        assertTrue(link.startsWith(TestConfig.BASE_URL + TestConfig.MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER), link);
    }

    @Test
    void unknownEmailGetsNoLinkAndStoresNoToken() {
        var tokens = tokens();
        assertEquals("", createLink("nobody@example.com"));
        assertEquals(tokens, tokens());
    }

    @Test
    void linkIgnoresCaseAndSurroundingWhitespaceOfEmail() {
        assertNotEquals("", createLink("  Alice@Example.COM "));
    }

    @Test
    void storeHoldsOnlyHashOfToken() {
        var token = tokenOf(createLink(ALICE));
        var hashes = Arrays.asList(get(TOKENS + "?" + TokensServlet.HASHES).body().split(","));
        assertTrue(hashes.contains(sha256(token)), hashes::toString);
        assertFalse(hashes.contains(token), hashes::toString);
    }

    @Test
    void confirmLogsInWithGroupsAndRedirectsToLandingPage() {
        var response = confirm(tokenOf(createLink(ALICE)));
        assertEquals(302, response.statusCode(), response.body());
        assertEquals("/", redirectPath(response));
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
    }

    @Test
    void confirmReturnsToPageWhichNeededLogin() {
        get("user/saved");
        assertEquals("/user/saved", redirectPath(confirm(tokenOf(createLink(ALICE)))));
    }

    @Test
    void confirmChangesSessionId() {
        var token = tokenOf(createLink(ALICE));
        get(MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + token);
        var sessionId = cookies().get(SESSION_COOKIE);
        assertNotNull(sessionId);
        confirm(token);
        assertNotEquals(sessionId, cookies().get(SESSION_COOKIE));
    }

    @Test
    void tokenWorksOnce() {
        var token = tokenOf(createLink(ALICE));
        assertEquals(AuthenticationStatus.SUCCESS.name(), status(token));
        newBrowser();
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(token));
    }

    @Test
    void expiredTokenFails() {
        var token = tokenOf(createLink(ALICE));
        post(TOKENS, Map.of());
        assertEquals(ConfirmServlet.FAILED, confirm(token).body());
    }

    @Test
    void newLinkReplacesOldOne() {
        var oldToken = tokenOf(createLink(ALICE));
        var newToken = tokenOf(createLink(ALICE));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(oldToken));
        assertEquals(AuthenticationStatus.SUCCESS.name(), status(newToken));
    }

    @Test
    void unknownTokenFails() {
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status("unknown"));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(""));
    }

    @Test
    void emptyTokenFailsWithoutLogout() {
        confirm(tokenOf(createLink(ALICE)));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(""));
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
    }

    @Test
    void unknownTokenLogsOutWhenLoggedIn() {
        confirm(tokenOf(createLink(ALICE)));
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status("unknown"));
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void loginSetsNoRememberMeCookie() {
        confirm(tokenOf(createLink(ALICE)));
        assertFalse(cookies().containsKey(REMEMBER_ME_COOKIE));
    }

    @Test
    void rememberMeTokenIsNoMagicLink() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", ALICE, "password", PASSWORD)).body());
        var rememberMeToken = cookies().get(REMEMBER_ME_COOKIE);
        newBrowser();
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), status(rememberMeToken));
    }

    @Test
    void magicLinkPageDoesNotLogInByItself() {
        var token = tokenOf(createLink(ALICE));
        var response = get(MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + token);
        assertEquals(200, response.statusCode(), response.body());
        assertMagicLinkHeaders(response);
        assertEquals(302, get(WHOAMI).statusCode());
        assertEquals(AuthenticationStatus.SUCCESS.name(), status(token));
    }

    @Test
    void buttonOnMagicLinkPageLogsIn() {
        var response = submit(MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(ALICE)), Map.of(), "login");
        assertEquals(302, response.statusCode(), response.body());
        assertEquals(ALICE_IN_ROLE, get(WHOAMI).body());
    }

    @Test
    void buttonOnMagicLinkPageWithInvalidTokenShowsLoginFailedMessage() {
        var response = submit("confirm.xhtml?" + TOKEN_PARAMETER + "unknown", Map.of(), "login");
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains("Login failed."), response.body());
    }

    @Test
    void magicLinkPageShowsWhomLinkLogsIn() {
        var body = get(MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(ALICE))).body();
        assertTrue(body.contains("Log in as " + ALICE + "?"), body);
    }

    @Test
    void magicLinkPageTellsLinkIsUsed() {
        var token = tokenOf(createLink(ALICE));
        status(token);
        newBrowser();
        var body = get(MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + token).body();
        assertTrue(body.contains("used or expired"), body);
        assertFalse(body.contains("Log in as"), body);
    }

    @Test
    void magicLinkPageTellsWhoIsLoggedInAlready() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", TestUsers.BOB, "password", PASSWORD)).body());
        var body = get(MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(ALICE))).body();
        assertTrue(body.contains("You are logged in as " + TestUsers.BOB + "."), body);
        assertTrue(body.contains("Log in as " + ALICE + "?"), body);
    }

    @Test
    void magicLinkPageOfLoggedInUserOffersLoginAgain() {
        confirm(tokenOf(createLink(ALICE)));
        var body = get(MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + tokenOf(createLink(ALICE))).body();
        assertTrue(body.contains("You are logged in as " + ALICE + "."), body);
        assertTrue(body.contains("Log in as " + ALICE + "?"), body);
    }

    @Test
    void linkUsedBetweenRenderAndClickLogsNobodyIn() {
        var token = tokenOf(createLink(ALICE));
        var page = MAGIC_LINK_PAGE + "?" + TOKEN_PARAMETER + token;
        var parameters = formParameters(page, Map.of(), "login");
        var sessionCookies = cookies();
        newBrowser();
        assertEquals(AuthenticationStatus.SUCCESS.name(), status(token));
        newBrowser();
        sessionCookies.forEach(this::addCookie);
        var body = post(page, parameters).body();
        assertTrue(body.contains("used or expired"), body);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void sendMagicLinkMailsLinkInBackground() {
        var body = submit(SEND_LINK_PAGE, Map.of("email", ALICE.toUpperCase()), "sendMagicLink").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
        assertEquals(AuthenticationStatus.SUCCESS.name(), status(tokenOf(awaitMail(ALICE))));
    }

    @Test
    void sendMagicLinkWithInvalidEmailFailsValidationOfApplication() {
        var tokensBefore = tokens();
        var body = submit(SEND_LINK_PAGE, Map.of("email", "no email"), "sendMagicLink").body();
        assertFalse(body.contains(SENT_MESSAGE), body);
        assertTrue(body.contains("id=\"form:emailMessage\""), body);
        assertEquals(tokensBefore, tokens());
    }

    @Test
    void encodedMagicLinkGetsMagicLinkHeaders() {
        var token = tokenOf(createLink(ALICE));
        assertMagicLinkHeaders(get(MAGIC_LINK_PAGE + "?%74oken=" + token));
        assertMagicLinkHeaders(get(MAGIC_LINK_PAGE.replace("l", "%6C") + "?" + TOKEN_PARAMETER + token));
    }

    @Test
    void sendMagicLinkShowsSameMessageForUnknownEmail() {
        var body = submit(SEND_LINK_PAGE, Map.of("email", UNKNOWN), "sendMagicLink").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
    }

    @Test
    void sendMagicLinkShowsSameMessageWhenMailerFails() {
        var response = submit(SEND_LINK_PAGE, Map.of("email", TestUsers.CAROL), "sendMagicLink");
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains(SENT_MESSAGE), response.body());
    }

    @Test
    void sendMagicLinkDoesNotWaitForMailer() {
        var body = submit(SEND_LINK_PAGE, Map.of("email", TestUsers.DAVE), "sendMagicLink").body();
        assertTrue(body.contains(SENT_MESSAGE), body);
        assertEquals("", get(MAILBOX + TestUsers.DAVE).body());
        post("mailbox", Map.of());
        assertTrue(awaitMail(TestUsers.DAVE).startsWith(TestConfig.BASE_URL));
    }

    private String createLink(String email) {
        return post("link", Map.of("email", email)).body();
    }

    private HttpResponse<String> confirm(String token) {
        return post("confirm", Map.of("token", token));
    }

    private String status(String token) {
        return post("status", Map.of("token", token)).body();
    }

    private String awaitMail(String email) {
        var deadline = System.nanoTime() + MAIL_TIMEOUT.toNanos();

        while (System.nanoTime() < deadline) {
            var link = get(MAILBOX + email).body();

            if (!link.isEmpty()) {
                return link;
            }

            pause();
        }

        throw new AssertionError("No mail for " + email + " within " + MAIL_TIMEOUT);
    }

    private long tokens() {
        return Long.parseLong(get(TOKENS).body());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void pause() {
        try {
            Thread.sleep(MAIL_POLL.toMillis());
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    private static String tokenOf(String link) {
        var query = URI.create(link).getRawQuery();
        assertTrue(query.startsWith(TOKEN_PARAMETER), link);
        return query.substring(TOKEN_PARAMETER.length());
    }

}
