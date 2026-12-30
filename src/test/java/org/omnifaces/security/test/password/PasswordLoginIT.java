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
package org.omnifaces.security.test.password;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.password.TestUsers.ACCENTED;
import static org.omnifaces.security.test.password.TestUsers.ACCENTED_PASSWORD;
import static org.omnifaces.security.test.password.TestUsers.ADMIN;
import static org.omnifaces.security.test.password.TestUsers.ALICE;
import static org.omnifaces.security.test.password.TestUsers.LEGACY;
import static org.omnifaces.security.test.password.TestUsers.LEGACY_ITERATIONS;
import static org.omnifaces.security.test.password.TestUsers.NO_PASSWORD;
import static org.omnifaces.security.test.password.TestUsers.PASSWORD;

import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.nofaces.RedirectServlet;

/**
 * Login by password through the {@code security} bean on a Faces page, and through {@code SecurityAuthenticator} on a servlet and on Jakarta REST. A protected
 * page redirects to the login page and back after login. A protected REST resource answers 401. A failed login does not reveal whether the email is known.
 */
public class PasswordLoginIT extends OmniSecurityIT {

    private static final String WHOAMI = "user/whoami";
    private static final String WHOAMI_PATH = "/" + WHOAMI;
    private static final String LOGIN = TestConfig.LOGIN_PAGE.substring(1);
    private static final String PROFILE = "user/profile.xhtml";
    private static final String PROFILE_PATH = "/" + PROFILE;
    private static final String AUTHENTICATE = "authenticate";
    private static final String AUTHENTICATE_PATH = "/" + AUTHENTICATE;
    private static final String LOGOUT = "logout.xhtml";
    private static final String API_LOGIN = "api/login";
    private static final String AJAX_LOGIN = "ajaxlogin.xhtml";
    private static final String AJAX_LOGOUT = "ajaxlogout.xhtml";
    private static final String MESSAGES = "messages";
    private static final String LOGIN_AND_REDIRECT = "redirect/login";
    private static final String LOGOUT_AND_REDIRECT = "redirect/logout";
    private static final String NAVIGATE = "navigate";
    private static final String EMAIL = "email";
    private static final String PASSWORD_FIELD = "password";
    private static final String FACES_REQUEST = "Faces-Request";
    private static final String PARTIAL_AJAX = "partial/ajax";
    private static final String REFERER = "Referer";
    private static final String SEC_FETCH_MODE = "Sec-Fetch-Mode";
    private static final String SEC_FETCH_DEST = "Sec-Fetch-Dest";

    private static final String LOGGED_IN_AS_ALICE = ALICE + " true";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(PasswordLoginIT.class).addClass(RedirectServlet.class);
    }

    @Test
    void protectedPageRedirectsToLoginPage() {
        var response = get(WHOAMI);
        assertEquals(302, response.statusCode());
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(response));
    }

    @Test
    void loginRedirectsBackToProtectedPage() {
        get(WHOAMI);
        var response = login(ALICE, PASSWORD);
        assertEquals(302, response.statusCode());
        assertEquals(WHOAMI_PATH, redirectPath(response));
        assertEquals(LOGGED_IN_AS_ALICE, get(WHOAMI).body());
    }

    @Test
    void ajaxLoginGetsPartialRedirect() {
        assertPartialRedirect(ajaxLogin(ALICE, PASSWORD), TestConfig.LANDING_PAGE);
        assertEquals(LOGGED_IN_AS_ALICE, get(WHOAMI).body());
    }

    @Test
    void ajaxLoginWithWrongPasswordRendersMessage() {
        var response = ajaxLogin(ALICE, "wrong");
        assertTrue(response.body().contains("<update id=\"" + MESSAGES + "\">"), response.body());
        assertLoginFailed(response);
    }

    @Test
    void logoutByAjaxButtonGetsPartialRedirect() {
        login(ALICE, PASSWORD);
        assertPartialRedirect(submitAjax(AJAX_LOGOUT, Map.of(), "logout", "@none"), TestConfig.LOGOUT_PAGE);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void loginAndRedirectRedirectsToLandingPage() {
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(loginAndRedirect(ALICE, PASSWORD)));
        assertEquals(LOGGED_IN_AS_ALICE, get(WHOAMI).body());
    }

    @Test
    void loginAndRedirectAsAdminRedirectsToAdminLandingPage() {
        assertEquals(TestConfig.ADMIN_LANDING_PAGE, redirectPath(loginAndRedirect(ADMIN, PASSWORD)));
    }

    @Test
    void loginAndRedirectRedirectsToSavedRequest() {
        saveRequest(baseURL.getPath() + WHOAMI);
        assertEquals(WHOAMI_PATH, redirectPath(loginAndRedirect(ALICE, PASSWORD)));
    }

    @Test
    void loginAndRedirectWithWrongPasswordLeavesResponseToCaller() {
        var response = loginAndRedirect(ALICE, "wrong");
        assertEquals(200, response.statusCode());
        assertEquals("failed", response.body());
    }

    @Test
    void ajaxLoginAndRedirectGetsPartialRedirect() {
        assertPartialRedirect(post(LOGIN_AND_REDIRECT, Map.of(EMAIL, ALICE, PASSWORD_FIELD, PASSWORD), FACES_REQUEST, PARTIAL_AJAX), TestConfig.LANDING_PAGE);
    }

    @Test
    void logoutAndRedirectRedirectsToLogoutPage() {
        login(ALICE, PASSWORD);
        assertEquals(TestConfig.LOGOUT_PAGE, redirectPath(post(LOGOUT_AND_REDIRECT, Map.of())));
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void ajaxLogoutAndRedirectGetsPartialRedirect() {
        login(ALICE, PASSWORD);
        assertPartialRedirect(post(LOGOUT_AND_REDIRECT, Map.of(), FACES_REQUEST, PARTIAL_AJAX), TestConfig.LOGOUT_PAGE);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void loginAsAdminRedirectsToAdminLandingPage() {
        assertEquals(TestConfig.ADMIN_LANDING_PAGE, redirectPath(login(ADMIN, PASSWORD)));
    }

    @Test
    void loginWithoutProtectedPageRedirectsToLandingPage() {
        var response = login(ALICE, PASSWORD);
        assertEquals(302, response.statusCode());
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(response));
        assertEquals(LOGGED_IN_AS_ALICE, get("user/home").body());
    }

    @Test
    void emailIsTrimmedAndCaseInsensitive() {
        assertEquals(302, login(" Alice@Example.COM ", PASSWORD).statusCode());
        assertEquals(LOGGED_IN_AS_ALICE, get(WHOAMI).body());
    }

    @Test
    void wrongPasswordFails() {
        assertLoginFailed(login(ALICE, "wrong"));
    }

    @Test
    void unknownEmailFailsLikeWrongPassword() {
        assertLoginFailed(login("unknown@example.com", PASSWORD));
    }

    @Test
    void loginChangesSessionId() {
        get(LOGIN);
        var before = cookies().get(SESSION_COOKIE);
        login(ALICE, PASSWORD);
        var after = cookies().get(SESSION_COOKIE);
        assertTrue(before != null && after != null, "session cookie before and after login");
        assertNotEquals(before, after);
    }

    @Test
    void logoutEndsLogin() {
        login(ALICE, PASSWORD);
        assertEquals(200, get(WHOAMI).statusCode());
        var response = submit(LOGOUT, Map.of(), "logout");
        assertEquals(302, response.statusCode());
        assertEquals(TestConfig.LOGOUT_PAGE, redirectPath(response));
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void loginRedirectsBackWithQueryString() {
        get(WHOAMI + "?a=1&b=2");
        assertEquals(WHOAMI_PATH + "?a=1&b=2", redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void protectedPostWithoutRefererIsNotRemembered() {
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(post(WHOAMI, Map.of())));
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void protectedPostReturnsToPageOfItsFormAfterLogin() {
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(post(WHOAMI, Map.of(), REFERER, baseURL + PROFILE + "?tab=1")));
        assertEquals(PROFILE_PATH + "?tab=1", redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void pageOfLoggedInUserIsNotStored() {
        login(ALICE, PASSWORD);
        assertTrue(cacheControl(get(WHOAMI)).contains("no-store"), () -> cacheControl(get(WHOAMI)));
        assertTrue(cacheControl(get(PROFILE)).contains("no-store"), () -> cacheControl(get(PROFILE)));
    }

    @Test
    void publicPageIsStored() {
        assertFalse(cacheControl(get("goodbye")).contains("no-store"), () -> cacheControl(get("goodbye")));
    }

    @Test
    void filterOfApplicationCanLetPageOfLoggedInUserBeStored() {
        login(ALICE, PASSWORD);
        assertEquals("[max-age=60]", cacheControl(get(WHOAMI + "?" + CachingFilter.PARAMETER + "=max-age%3D60")));
    }

    @Test
    void onlyLogoutOfLoggedInUserSetsLogoutCookie() {
        assertFalse(setsLogoutCookie(post(LOGOUT_AND_REDIRECT, Map.of())));
        login(ALICE, PASSWORD);
        assertFalse(setsLogoutCookie(get(WHOAMI)));
        assertTrue(setsLogoutCookie(post(LOGOUT_AND_REDIRECT, Map.of())));
        login(ALICE, PASSWORD);
        assertTrue(setsLogoutCookie(submitAjax(AJAX_LOGOUT, Map.of(), "logout", "@none")));
    }

    private static String cacheControl(HttpResponse<String> response) {
        return response.headers().allValues("Cache-Control").toString();
    }

    private static boolean setsLogoutCookie(HttpResponse<String> response) {
        return response.headers().allValues("Set-Cookie").stream().anyMatch(cookie -> cookie.startsWith("OmniSecurity-Logout="));
    }

    @Test
    void protectedNavigationRedirectsToLogin() {
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(fetch(WHOAMI, SEC_FETCH_MODE, NAVIGATE, SEC_FETCH_DEST, "document")));
        assertEquals(WHOAMI_PATH, redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void protectedFrameNavigationIsNotRemembered() {
        get(WHOAMI, SEC_FETCH_MODE, NAVIGATE, SEC_FETCH_DEST, "document");
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(fetch(WHOAMI + "?frame", SEC_FETCH_MODE, NAVIGATE, SEC_FETCH_DEST, "iframe")));
        assertEquals(WHOAMI_PATH, redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void protectedSubresourceAnswers401() {
        get(WHOAMI);
        assertEquals(401, fetch(WHOAMI + "?image", SEC_FETCH_MODE, "no-cors", SEC_FETCH_DEST, "image", ACCEPT, "image/*").statusCode());
        assertEquals(WHOAMI_PATH, redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void protectedScriptFetchAnswers401() {
        assertEquals(401, fetch(WHOAMI, SEC_FETCH_MODE, "cors", SEC_FETCH_DEST, "empty", ACCEPT, "*/*").statusCode());
    }

    @Test
    void protectedRequestWithoutHeadersAnswers401() {
        assertEquals(401, fetch(WHOAMI).statusCode());
    }

    @Test
    void navigationHeaderWinsOverAccept() {
        assertEquals(401, fetch(WHOAMI, SEC_FETCH_MODE, "cors", ACCEPT, "text/html").statusCode());
    }

    @Test
    void savedRequestOutsideApplicationIsIgnored() {
        for (var url : new String[] { "//evil.example.com/x", "https://evil.example.com/x", "/elsewhere/x" }) {
            newBrowser();
            saveRequest(url);
            assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(ALICE, PASSWORD)), url);
        }
    }

    @Test
    void protectedAjaxRequestGetsPartialRedirect() {
        var response = get(WHOAMI, FACES_REQUEST, PARTIAL_AJAX);
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Content-Type").orElse("").startsWith("text/xml"), response.headers().toString());
        assertPartialRedirect(response, TestConfig.LOGIN_PAGE);
    }

    @Test
    void protectedAjaxRequestReturnsToItsPageAfterLogin() {
        get(WHOAMI, FACES_REQUEST, PARTIAL_AJAX, REFERER, baseURL + PROFILE + "?tab=1");
        assertEquals(PROFILE_PATH + "?tab=1", redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void protectedAjaxRequestWithRefererOutsideApplicationLandsOnLandingPage() {
        get(WHOAMI, FACES_REQUEST, PARTIAL_AJAX, REFERER, "https://evil.example.com/x");
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void authenticateWithoutLoginRedirectsNavigationToLogin() {
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(get(AUTHENTICATE)));
        assertEquals(AUTHENTICATE_PATH, redirectPath(login(ALICE, PASSWORD)));
        assertEquals(ALICE, get(AUTHENTICATE).body());
    }

    @Test
    void authenticateWithoutLoginRedirectsFacesAjaxToLogin() {
        var response = get(AUTHENTICATE, FACES_REQUEST, PARTIAL_AJAX, REFERER, baseURL + PROFILE);
        assertPartialRedirect(response, TestConfig.LOGIN_PAGE);
        assertEquals(PROFILE_PATH, redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void loginAfterAuthenticateBehindForwardReturnsToRequestedPage() {
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(get("forward?id=1")));
        assertEquals("/forward?id=1", redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void authenticateWithoutLoginAnswers401ToScript() {
        assertEquals(401, fetch(AUTHENTICATE, ACCEPT, "*/*").statusCode());
    }

    @Test
    void nonAsciiPasswordLogsInByFacesServletAndRest() {
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(login(ACCENTED, ACCENTED_PASSWORD)));
        newBrowser();
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(loginAndRedirect(ACCENTED, ACCENTED_PASSWORD)));
        newBrowser();
        assertEquals(204, post(API_LOGIN, Map.of(EMAIL, ACCENTED, PASSWORD_FIELD, ACCENTED_PASSWORD)).statusCode());
    }

    @Test
    void userWithoutPasswordFails() {
        assertLoginFailed(login(NO_PASSWORD, PASSWORD));
    }

    @Test
    void loginWhileLoggedInKeepsSavedRequest() {
        login(ALICE, PASSWORD);
        saveRequest(baseURL.getPath() + WHOAMI);
        assertEquals(WHOAMI_PATH, redirectPath(login(ALICE, PASSWORD)));
    }

    @Test
    void loginWhileLoggedInLogsInAgain() {
        login(ALICE, PASSWORD);
        var response = login(ALICE, PASSWORD);
        assertEquals(TestConfig.LANDING_PAGE, redirectPath(response));
        assertEquals(LOGGED_IN_AS_ALICE, get(WHOAMI).body());
    }

    @Test
    void securityBeanProvidesLoggedInUser() {
        login(ALICE, PASSWORD);
        assertTrue(get(PROFILE).body().contains("<span id=\"email\">" + ALICE + "</span>"));
    }

    @Test
    void protectedRestResourceAnswers401() {
        assertEquals(401, fetchMe().statusCode());
    }

    @Test
    void restLogin() {
        assertEquals(204, post(API_LOGIN, Map.of(EMAIL, ALICE, PASSWORD_FIELD, PASSWORD)).statusCode());
        var response = fetchMe();
        assertEquals(200, response.statusCode());
        assertEquals(ALICE, response.body());
    }

    @Test
    void restLogout() {
        post(API_LOGIN, Map.of(EMAIL, ALICE, PASSWORD_FIELD, PASSWORD));
        assertEquals(200, fetchMe().statusCode());
        assertEquals(204, post("api/logout", Map.of()).statusCode());
        assertEquals(401, fetchMe().statusCode());
    }

    @Test
    void restLoginWithWrongPasswordAnswers401() {
        assertEquals(401, post(API_LOGIN, Map.of(EMAIL, ALICE, PASSWORD_FIELD, "wrong")).statusCode());
        assertEquals(401, fetchMe().statusCode());
    }

    @Test
    void passwordHashHasConfiguredIterations() {
        assertEquals(String.valueOf(TestConfig.ITERATIONS), iterationsOf(get("passwordhash?password=secret").body()));
    }

    @Test
    void loginRehashesPasswordHashWithFewerIterations() {
        assertEquals(LEGACY_ITERATIONS, iterationsOf(get("passwordhash?email=" + LEGACY).body()));
        assertEquals(302, login(LEGACY, PASSWORD).statusCode());
        assertEquals(String.valueOf(TestConfig.ITERATIONS), iterationsOf(get("passwordhash?email=" + LEGACY).body()));
        newBrowser();
        assertEquals(302, login(LEGACY, PASSWORD).statusCode());
    }

    /**
     * Returns the iterations of the given hash, which has the format {@code algorithm:iterations:salt:hash} of {@code Pbkdf2PasswordHash}.
     */
    private static String iterationsOf(String passwordHash) {
        return passwordHash.split(":")[1];
    }

    private HttpResponse<String> login(String email, String password) {
        return submit(LOGIN, Map.of(EMAIL, email, PASSWORD_FIELD, password), "login");
    }

    private HttpResponse<String> ajaxLogin(String email, String password) {
        return submitAjax(AJAX_LOGIN, Map.of(EMAIL, email, PASSWORD_FIELD, password), "login", MESSAGES);
    }

    private void assertLoginFailed(HttpResponse<String> response) {
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains(TestConfig.LOGIN_FAILED), response.body());
        assertNotEquals(200, get(WHOAMI).statusCode());
    }

    private HttpResponse<String> fetchMe() {
        return fetch("api/me", ACCEPT, "application/json");
    }

    private HttpResponse<String> loginAndRedirect(String email, String password) {
        return post(LOGIN_AND_REDIRECT, Map.of(EMAIL, email, PASSWORD_FIELD, password));
    }

    private void saveRequest(String url) {
        get("saverequest?url=" + URLEncoder.encode(url, StandardCharsets.UTF_8));
    }

}
