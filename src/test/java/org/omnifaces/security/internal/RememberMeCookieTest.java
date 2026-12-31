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
package org.omnifaces.security.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.Test;

/**
 * The remember me cookie has the strictest prefix which a browser accepts for the request, and only the cookie of that name counts.
 */
class RememberMeCookieTest {

    private static final String PLAIN = "JREMEMBERMEID";
    private static final String HOST = "__Host-JREMEMBERMEID";
    private static final String SECURE = "__Secure-JREMEMBERMEID";
    private static final String TOKEN = "token";
    private static final String CONTEXT_PATH = "/app";

    @Test
    void prefixDependsOnHttpsAndContextPath() {
        assertEquals(HOST, RememberMeCookie.getName(request(true, "")));
        assertEquals(SECURE, RememberMeCookie.getName(request(true, CONTEXT_PATH)));
        assertEquals(PLAIN, RememberMeCookie.getName(request(false, "")));
        assertEquals(PLAIN, RememberMeCookie.getName(request(false, CONTEXT_PATH)));
    }

    @Test
    void secureRequestIgnoresCookieWithWeakerName() {
        assertEquals(Optional.empty(), RememberMeCookie.find(request(true, "", PLAIN, SECURE)));
        assertEquals(Optional.empty(), RememberMeCookie.find(request(true, CONTEXT_PATH, PLAIN)));
        assertEquals(Optional.of(TOKEN), RememberMeCookie.find(request(true, CONTEXT_PATH, PLAIN, SECURE)));
        assertEquals(Optional.of(TOKEN), RememberMeCookie.find(request(false, CONTEXT_PATH, PLAIN)));
    }

    @Test
    void filterWhichTellsAnotherSchemeOrContextPathDoesNotChangeName() {
        var wrapped = new HttpServletRequestWrapper(new HttpServletRequestWrapper(request(false, "", PLAIN))) {

            @Override
            public boolean isSecure() {
                return true;
            }

        };
        assertEquals(PLAIN, RememberMeCookie.getName(wrapped));
        assertEquals(Optional.of(TOKEN), RememberMeCookie.find(wrapped));
        assertEquals(SECURE, RememberMeCookie.getName(new HttpServletRequestWrapper(request(true, CONTEXT_PATH)) {

            @Override
            public String getContextPath() {
                return "";
            }

        }));
    }

    @Test
    void logoutOnSecureRequestAlsoRemovesCookieWithoutPrefix() {
        assertEquals(List.of(SECURE, PLAIN), removeAll(request(true, CONTEXT_PATH, PLAIN, SECURE)));
        assertEquals(List.of(PLAIN), removeAll(request(true, CONTEXT_PATH, PLAIN)));
        assertEquals(List.of(), removeAll(request(false, CONTEXT_PATH, PLAIN)));
    }

    @Test
    void onlySecureRequestHasInsecureToken() {
        assertEquals(Optional.of(TOKEN), RememberMeCookie.findInsecure(request(true, "", PLAIN)));
        assertEquals(Optional.empty(), RememberMeCookie.findInsecure(request(true, "", HOST)));
        assertEquals(Optional.empty(), RememberMeCookie.findInsecure(request(false, "", PLAIN)));
    }

    @Test
    void removalHasPathAndSecureOfPrefix() {
        assertRemoves("/", request(true, "", HOST), HOST);
        assertRemoves(CONTEXT_PATH, request(true, CONTEXT_PATH, SECURE), SECURE);
    }

    @Test
    void cookieWhoseValueIsClearedIsStillRemoved() {
        var request = request(true, CONTEXT_PATH, SECURE);
        request.getCookies()[0].setValue(null);
        assertEquals(Optional.empty(), RememberMeCookie.find(request));
        assertRemoves(CONTEXT_PATH, request, SECURE);
    }

    @Test
    void nothingIsRemovedWithoutCookieOrPrefix() {
        assertEquals(List.of(), remove(request(true, "")));
        assertEquals(List.of(), remove(request(true, "", PLAIN)));
        assertEquals(List.of(), remove(request(false, "", PLAIN)));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void assertRemoves(String path, HttpServletRequest request, String name) {
        var removed = remove(request);
        assertEquals(1, removed.size());
        var cookie = removed.get(0);
        assertEquals(name, cookie.getName());
        assertEquals(path, cookie.getPath());
        assertEquals(0, cookie.getMaxAge());
        assertTrue(cookie.getSecure());
        assertTrue(cookie.isHttpOnly());
    }

    private static List<Cookie> remove(HttpServletRequest request) {
        var cookies = new ArrayList<Cookie>();
        RememberMeCookie.remove(request, stub(HttpServletResponse.class, (method, args) -> cookies.add((Cookie) args[0])));
        return cookies;
    }

    private static List<String> removeAll(HttpServletRequest request) {
        var names = new ArrayList<String>();
        RememberMeCookie.removeAll(request, stub(HttpServletResponse.class, (method, args) -> names.add(((Cookie) args[0]).getName())));
        return names;
    }

    private static HttpServletRequest request(boolean secure, String contextPath, String... cookieNames) {
        var cookies = List.of(cookieNames).stream().map(name -> new Cookie(name, TOKEN)).toArray(Cookie[]::new);
        return stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "isSecure" -> secure;
            case "getContextPath" -> contextPath;
            case "getCookies" -> cookies.length == 0 ? null : cookies;
            default -> throw new UnsupportedOperationException(method);
        });
    }

}
