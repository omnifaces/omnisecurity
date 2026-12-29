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
package org.omnifaces.security.test.magiclinkautologin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.magiclink.TestUsers.ALICE;
import static org.omnifaces.security.test.magiclink.TestUsers.BOB;
import static org.omnifaces.security.test.magiclink.TestUsers.CAROL;
import static org.omnifaces.security.test.magiclink.TestUsers.DAVE;
import static org.omnifaces.security.test.magiclink.TestUsers.PASSWORD;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.magiclink.ConfirmServlet;
import org.omnifaces.security.test.magiclink.LinkServlet;
import org.omnifaces.security.test.magiclink.TestUsers;
import org.omnifaces.security.test.magiclink.WhoAmIServlet;

/**
 * A direct magic link: a GET of the link logs in, changes the session ID, and redirects to the page which needed login, else to the landing page, evaluated
 * after login. The link points to the login page by default. A used or unknown token renders the page without login, and so does the link of a user who may not
 * set up MFA at login, which the page can tell apart. The name of the token parameter can differ per tenant.
 */
public class MagicLinkAutoLoginIT extends OmniSecurityIT {

    private static final String LOGIN_PAGE = "login.xhtml";
    private static final String TOKEN_PARAMETER = TestConfig.TOKEN_PARAMETER + "=";
    private static final String ANONYMOUS = "anonymous";
    private static final String SETUP_REFUSED = "setup refused";
    private static final String WHOAMI = "user/whoami";

    private static final String WEB_APP_END = "</web-app>";
    private static final String FRAMEWORK_FILTER = """
        <filter>
            <filter-name>framework</filter-name>
            <filter-class>org.omnifaces.security.test.magiclinkautologin.FrameworkFilter</filter-class>
        </filter>
        <filter-mapping>
            <filter-name>framework</filter-name>
            <url-pattern>/*</url-pattern>
        </filter-mapping>
        """;

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        var archive = createWebArchiveWithApp(MagicLinkAutoLoginIT.class).addClasses(
            LinkServlet.class, WhoAmIServlet.class, TestUsers.class,
            ConfirmServlet.class
        );
        return replaceInWebXml(archive, WEB_APP_END, FRAMEWORK_FILTER + WEB_APP_END);
    }

    @Test
    void linkPointsToLoginPageByDefault() {
        var link = createLink();
        assertTrue(link.startsWith(TestConfig.BASE_URL + "/" + LOGIN_PAGE + "?" + TOKEN_PARAMETER), link);
    }

    @Test
    void linkLogsInAndRedirectsToLandingPageEvaluatedAfterLogin() {
        var response = open(createLink());
        assertEquals(302, response.statusCode(), response.body());
        assertEquals(TestConfig.ROLE_LANDING_PAGE, redirectPath(response));
        assertEquals(ALICE + " " + true, get(WHOAMI).body());
    }

    @Test
    void linkReturnsToPageWhichNeededLogin() {
        get("user/saved");
        assertEquals("/user/saved", redirectPath(open(createLink())));
    }

    @Test
    void linkChangesSessionId() {
        get(WHOAMI);
        var sessionId = cookies().get(SESSION_COOKIE);
        assertNotNull(sessionId);
        open(createLink());
        assertNotEquals(sessionId, cookies().get(SESSION_COOKIE));
    }

    @Test
    void linkWorksOnce() {
        var link = createLink();
        open(link);
        newBrowser();
        var response = open(link);
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains(ANONYMOUS), response.body());
    }

    @Test
    void sendMagicLinkWithoutMailerFailsInCallingThread() {
        assertTrue(post("send", Map.of("email", ALICE)).body().contains("SecurityMailer"));
    }

    @Test
    void tokenByDefaultParameterNameDoesNotOpenLink() {
        var uri = URI.create(createLink());
        var response = get(LOGIN_PAGE + "?token=" + uri.getRawQuery().substring(TOKEN_PARAMETER.length()));
        assertTrue(response.body().contains(ANONYMOUS), response.body());
        assertTrue(response.headers().firstValue("Referrer-Policy").isEmpty(), response.headers().map()::toString);
        assertEquals(302, open(uri.toString()).statusCode());
    }

    @Test
    void tenantHasItsOwnParameterName() {
        var link = post("link", Map.of("email", ALICE, TestTenant.TENANT, "acme")).body();
        assertTrue(link.contains("?acme="), link);
        assertEquals(200, open(link).statusCode());
        assertEquals(302, open(link + "&" + TestTenant.TENANT + "=acme").statusCode());
        assertEquals(ALICE + " " + true, get(WHOAMI).body());
    }

    @Test
    void invalidParameterNameOfTenantFails() {
        var message = post("send", Map.of("email", ALICE, TestTenant.TENANT, "a&b")).body();
        assertTrue(message.contains("tokenParameter"), message);
        assertEquals(500, get(LOGIN_PAGE + "?x=1&" + TestTenant.TENANT + "=a%26b").statusCode());
        assertEquals(200, get(LOGIN_PAGE + "?x=1&" + TestTenant.TENANT + "=acme").statusCode());
    }

    @Test
    void unknownTokenRendersPageWithoutLogin() {
        var response = get(LOGIN_PAGE + "?" + TOKEN_PARAMETER + "unknown");
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains(ANONYMOUS), response.body());
    }

    @Test
    void linkGetsMagicLinkHeaders() {
        assertMagicLinkHeaders(open(createLink()));
    }

    @Test
    void invalidLinkKeepsLogin() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", BOB, "password", PASSWORD)).body());
        var response = get(LOGIN_PAGE + "?" + TOKEN_PARAMETER + "unknown");
        assertEquals(200, response.statusCode());
        assertEquals(BOB + " " + true, get(WHOAMI).body());
    }

    @Test
    void linkSetsNoRememberMeCookie() {
        open(createLink());
        assertFalse(cookies().containsKey(REMEMBER_ME_COOKIE));
    }

    @Test
    void linkLogsInAsItsUserAndEndsRememberMeOfAnother() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", BOB, "password", PASSWORD)).body());
        var rememberMeOfBob = cookies().get(REMEMBER_ME_COOKIE);
        assertEquals(302, open(createLink()).statusCode());
        assertEquals(ALICE + " " + true, get(WHOAMI).body());
        newBrowser();
        addCookie(REMEMBER_ME_COOKIE, rememberMeOfBob);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void postOfLinkDoesNotLogIn() {
        var link = createLink();
        var uri = URI.create(link);
        post(pathOf(uri), Map.of(TestConfig.TOKEN_PARAMETER, uri.getRawQuery().substring(TOKEN_PARAMETER.length())));
        assertEquals(302, get(WHOAMI).statusCode());
        assertEquals(302, open(link).statusCode());
    }

    @Test
    void linkLogsInBeforeDeclaredFilterWhichHandlesRequest() {
        var response = open(createLink() + "&" + FrameworkFilter.PARAMETER);
        assertEquals(302, response.statusCode(), response.body());
        assertEquals(ALICE + " " + true, get(WHOAMI).body());
    }

    @Test
    void linkOfUserWhoseEmailIsNoLongerVerifiedKeepsLogin() {
        var link = post("link", Map.of("email", DAVE)).body();
        post("unverify", Map.of("email", DAVE));
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", ALICE, "password", PASSWORD)).body());
        assertEquals(200, open(link).statusCode());
        assertEquals(ALICE + " " + true, get(WHOAMI).body());
    }

    @Test
    void pageTellsThatSetupIsRefused() {
        post("forbidsetup", Map.of("email", CAROL));
        var link = post("link", Map.of("email", CAROL)).body();
        var refused = open(link).body();
        assertTrue(refused.contains(ANONYMOUS) && refused.contains(SETUP_REFUSED), refused);
        assertTrue(refused.contains("You cannot log in this way."), refused);
        var used = open(link).body();
        assertTrue(used.contains(ANONYMOUS) && !used.contains(SETUP_REFUSED), used);
        assertTrue(used.contains("Login failed."), used);
    }

    @Test
    void tokenOnAnotherPageDoesNotLogIn() {
        var link = createLink();
        var response = get("public?" + URI.create(link).getRawQuery());
        assertEquals(PublicServlet.ANONYMOUS, response.body());
        assertEquals(302, get(WHOAMI).statusCode());
        assertEquals(302, open(link).statusCode());
    }

    private String createLink() {
        return post("link", Map.of("email", ALICE)).body();
    }

    private HttpResponse<String> open(String link) {
        var uri = URI.create(link);
        return get(pathOf(uri) + "?" + uri.getRawQuery());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the path of the given link relative to the context root, without leading slash.
     */
    private static String pathOf(URI link) {
        return link.getRawPath().substring(URI.create(TestConfig.BASE_URL).getRawPath().length() + 1);
    }

}
