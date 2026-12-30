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

import java.util.Locale;
import java.util.logging.Logger;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityConfig;

/**
 * Keeps responses which are private, show a secret, or whose URL holds one, out of caches.
 */
public final class Caching {

    private static final Logger logger = Logger.getLogger(Caching.class.getName());

    private static final String CACHE_CONTROL = "Cache-Control";
    private static final String NO_STORE = "no-store";
    private static final String TOO_LATE = "The response of %s is committed already, so it cannot get Cache-Control: no-store any more, and the browser may keep a"
        + " copy of the secret in it. Get the secret before the response is written, or set that header earlier, e.g. by the CacheControlFilter of OmniFaces.";

    private static final String LOGOUT_COOKIE = "OmniSecurity-Logout";
    private static final String SAME_SITE = "SameSite";
    private static final String LAX = "Lax";
    private static final String ROOT = "/";

    private Caching() {
        throw new AssertionError();
    }

    /**
     * Forbids the browser and any proxy to store the given response, unless it forbids that already.
     *
     * @param request The request.
     * @param response The response.
     * @throws IllegalStateException When the response is committed already, during development, see {@link SecurityConfig#baseURL()}. Else, it logs a warning
     * instead, so that the user can go on.
     */
    public static void forbid(HttpServletRequest request, HttpServletResponse response) {
        if (isForbidden(response)) {
            return;
        }

        if (!response.isCommitted()) {
            response.setHeader(CACHE_CONTROL, NO_STORE);
            return;
        }

        Mistakes.report(request.getServletContext(), logger, String.format(TOO_LATE, request.getServletPath()));
    }

    /**
     * Forbids the browser and any proxy to store the given response of a caller who is logged in, or whose login waits for its second step. The application
     * runs after this, so it can still set another header. It does nothing when the response is committed already, e.g. after a login which redirects.
     */
    static void forbidPrivate(HttpServletResponse response) {
        if (!response.isCommitted()) {
            response.setHeader(CACHE_CONTROL, NO_STORE);
        }
    }

    /**
     * Lets the browser drop the private pages which it keeps in memory for its back button, on logout. Chrome keeps a page there in spite of {@code no-store},
     * until a cookie of the page changes, and the session cookie need not change on logout. So this sets a cookie with another value each time, which expires
     * at once.
     */
    static void dropPages(HttpServletRequest request, HttpServletResponse response) {
        var cookie = new Cookie(LOGOUT_COOKIE, String.valueOf(System.nanoTime()));
        var contextPath = request.getContextPath();
        cookie.setPath(contextPath.isEmpty() ? ROOT : contextPath);
        cookie.setMaxAge(1);
        cookie.setHttpOnly(true);
        cookie.setSecure(request.isSecure());
        cookie.setAttribute(SAME_SITE, LAX);
        response.addCookie(cookie);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static boolean isForbidden(HttpServletResponse response) {
        return response.getHeaders(CACHE_CONTROL).stream().anyMatch(value -> value.toLowerCase(Locale.ROOT).contains(NO_STORE));
    }

}
