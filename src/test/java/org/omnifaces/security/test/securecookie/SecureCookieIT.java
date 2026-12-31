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
package org.omnifaces.security.test.securecookie;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.rememberme.TestUsers.ALICE;
import static org.omnifaces.security.test.rememberme.TestUsers.PASSWORD;

import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpClient.Version;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.password.LoginForm;
import org.omnifaces.security.test.rememberme.RememberMeIT;

/**
 * On a secure request, the remember me cookie is set, read and removed by a name with the prefix {@code __Secure-}, always with {@code Secure}, without which a
 * browser ignores it. A cookie without prefix, which somebody can plant over HTTP, does not log in.
 */
public class SecureCookieIT extends OmniSecurityIT {

    private static final String SECURE_COOKIE = "__Secure-" + REMEMBER_ME_COOKIE;
    private static final String WHOAMI = "user/whoami";
    private static final String SECURE = "secure";
    private static final String LOGIN = "email=" + ALICE + "&password=" + PASSWORD + "&rememberMe=true";
    private static final String NO_HTTPS = "";

    private HttpClient client;

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        var archive = addPackage(createWebArchiveWithApp(SecureCookieIT.class), RememberMeIT.class.getPackage()).addClass(LoginForm.class);
        return "tomee".equals(System.getProperty("it.server")) ? archive.addAsManifestResource("arquillian/tomee/context.xml", "context.xml") : archive;
    }

    @BeforeEach
    void trustEveryCertificate() throws GeneralSecurityException {
        var context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] { new TrustingManager() }, null);
        client = HttpClient.newBuilder().version(Version.HTTP_1_1).sslContext(context).build();
    }

    @Test
    void loginSetsCookieWithPrefix() {
        var response = login();
        assertEquals(AuthenticationStatus.SUCCESS.name(), response.body());
        assertFalse(setsCookie(response, REMEMBER_ME_COOKIE), response.headers().map()::toString);
        var cookie = setCookie(response, SECURE_COOKIE);
        assertTrue(cookie.contains("httponly"), cookie);
        assertTrue(isSecure(cookie), cookie);
    }

    @Test
    void cookieWithPrefixLogsInAndIsReplaced() {
        var token = tokenOf(login());
        var response = sendSecurely(WHOAMI, SECURE_COOKIE, token, null);
        assertEquals(ALICE + " true", response.body());
        assertBrowserKeepsNewCookie(response);
        assertNotEquals(token, tokenOf(response));
    }

    @Test
    void passwordLoginWithUnknownTokenSetsNewCookie() {
        var response = sendSecurely("login", SECURE_COOKIE, "unknown", LOGIN);
        assertEquals(AuthenticationStatus.SUCCESS.name(), response.body());
        assertBrowserKeepsNewCookie(response);
    }

    @Test
    void logoutEndsLoginOverHttp() {
        var response = post("login", Map.of("email", ALICE, "password", PASSWORD, "rememberMe", "true"));
        assertEquals(AuthenticationStatus.SUCCESS.name(), response.body());
        var token = cookies().get(REMEMBER_ME_COOKIE);
        sendSecurely("logout", REMEMBER_ME_COOKIE, token, "");
        newBrowser();
        addCookie(REMEMBER_ME_COOKIE, token);
        assertEquals(302, get(WHOAMI).statusCode());
    }

    @Test
    void cookieWithoutPrefixDoesNotLogIn() {
        var token = tokenOf(login());
        assertEquals(302, sendSecurely(WHOAMI, REMEMBER_ME_COOKIE, token, null).statusCode());
        assertEquals(ALICE + " true", sendSecurely(WHOAMI, SECURE_COOKIE, token, null).body());
    }

    @Test
    void browserAcceptsRemovalOnLogout() {
        var token = tokenOf(login());
        assertBrowserRemovesCookie(sendSecurely("logout", SECURE_COOKIE, token, ""));
        assertEquals(302, sendSecurely(WHOAMI, SECURE_COOKIE, token, null).statusCode());
    }

    @Test
    void browserAcceptsRemovalOfUnknownToken() {
        var response = sendSecurely(WHOAMI, SECURE_COOKIE, "unknown", null);
        assertEquals(302, response.statusCode());
        assertBrowserRemovesCookie(response);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Asserts that the last cookie is a new one, and that it logs in.
     */
    private void assertBrowserKeepsNewCookie(HttpResponse<String> response) {
        var cookie = setCookie(response, SECURE_COOKIE);
        assertTrue(isSecure(cookie), cookie);
        assertTrue(maxAgeSeconds(cookie) > 0, cookie);
        assertEquals(ALICE + " true", sendSecurely(WHOAMI, SECURE_COOKIE, tokenOf(response), null).body());
    }

    /**
     * Asserts that the cookie is gone in a browser, which ignores each {@code Set-Cookie} of a name with prefix without {@code Secure}.
     */
    private static void assertBrowserRemovesCookie(HttpResponse<String> response) {
        var accepted = setCookies(response).stream().filter(SecureCookieIT::isSecure).toList();
        assertFalse(accepted.isEmpty(), response.headers().map()::toString);
        var last = accepted.get(accepted.size() - 1);
        assertTrue(maxAgeSeconds(last) <= 0, last);
    }

    private static List<String> setCookies(HttpResponse<String> response) {
        return response.headers().allValues("Set-Cookie").stream().filter(header -> header.startsWith(SECURE_COOKIE + "="))
            .map(header -> header.toLowerCase(Locale.ROOT)).toList();
    }

    private static boolean isSecure(String setCookie) {
        return List.of(setCookie.split("; ?")).contains(SECURE);
    }

    private static String tokenOf(HttpResponse<String> response) {
        return response.headers().allValues("Set-Cookie").stream().filter(header -> header.startsWith(SECURE_COOKIE + "=")).reduce((first, second) -> second)
            .map(header -> header.substring(header.indexOf('=') + 1, header.indexOf(';'))).orElseThrow();
    }

    private HttpResponse<String> login() {
        return sendSecurely("login", null, null, LOGIN);
    }

    /**
     * Sends a request as a new browser over HTTPS, with the given cookie, if any: a POST request with the given form when there is one, else a GET request.
     */
    private HttpResponse<String> sendSecurely(String path, String cookieName, String cookieValue, String form) {
        var port = System.getProperty("test.https.port", NO_HTTPS);
        var uri = NO_HTTPS.equals(port) ? baseURL.toString() : "https://" + baseURL.getHost() + ":" + port + baseURL.getPath();
        var request = HttpRequest.newBuilder(URI.create(uri + path)).header("Accept", "text/html").header("X-Forwarded-Proto", "https");

        if (cookieName != null) {
            request.header("Cookie", cookieName + "=" + cookieValue);
        }

        if (form != null) {
            request.header("Content-Type", "application/x-www-form-urlencoded").POST(BodyPublishers.ofString(form));
        }

        try {
            return client.send(request.build(), BodyHandlers.ofString());
        }
        catch (IOException e) {
            throw new IllegalStateException(e);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    /**
     * Trusts the self-signed certificate of a test server, whatever its host name.
     */
    private static class TrustingManager extends X509ExtendedTrustManager {

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            // Trusted.
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {
            // Trusted.
        }

        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            // Trusted.
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
            // Trusted.
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {
            // Trusted.
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            // Trusted.
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return new X509Certificate[0];
        }

    }

}
