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

import java.util.Optional;

import jakarta.servlet.ServletRequestWrapper;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * The cookie of a login with remember me. On a secure request its name has a prefix, by which a browser refuses the cookie unless it is set over HTTPS with
 * {@code Secure}: {@code __Host-} for an application at the root, which also refuses it from another host of the same domain, else {@code __Secure-}, because
 * {@code __Host-} needs the path {@code /}. So nobody can plant the cookie of another user over HTTP. A request which is not secure has the name without
 * prefix.
 */
final class RememberMeCookie {

    private static final String NAME = "JREMEMBERMEID";
    private static final String HOST_PREFIX = "__Host-";
    private static final String SECURE_PREFIX = "__Secure-";
    private static final String ROOT = "/";

    private RememberMeCookie() {
        throw new AssertionError();
    }

    /**
     * Returns the name of the cookie for the given request, as the server received it: a filter of the application may wrap it and tell another scheme or
     * context path, but the server logs in by the cookie before any filter.
     */
    static String getName(HttpServletRequest request) {
        var received = unwrap(request);

        if (!received.isSecure()) {
            return NAME;
        }

        return (received.getContextPath().isEmpty() ? HOST_PREFIX : SECURE_PREFIX) + NAME;
    }

    /**
     * Returns the token in the cookie of the given request, if any.
     */
    static Optional<String> find(HttpServletRequest request) {
        return Optional.ofNullable(findCookie(request, getName(request))).map(Cookie::getValue);
    }

    /**
     * Returns the token in the cookie without prefix of the given secure request, if any: of a login over HTTP. It may not log in, only be logged out.
     */
    static Optional<String> findInsecure(HttpServletRequest request) {
        return NAME.equals(getName(request)) ? Optional.empty() : Optional.ofNullable(findCookie(request, NAME)).map(Cookie::getValue);
    }

    /**
     * Lets the browser delete the cookie of the given secure request, if any. A browser ignores the deletion of a cookie with prefix which lacks
     * {@code Secure}, and not every implementation of {@code RememberMe} sets it.
     */
    static void remove(HttpServletRequest request, HttpServletResponse response) {
        var name = getName(request);

        // TODO: remove once fixed in every supported version, TomEE included: https://github.com/eclipse-ee4j/soteria/pull/437
        if (!NAME.equals(name)) {
            remove(request, response, name);
        }
    }

    /**
     * Lets the browser delete the cookies of the given secure request on logout, as {@link #remove(HttpServletRequest, HttpServletResponse)} does, and also the
     * one of a login over HTTP.
     */
    static void removeAll(HttpServletRequest request, HttpServletResponse response) {
        remove(request, response);

        if (findInsecure(request).isPresent()) {
            remove(request, response, NAME);
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void remove(HttpServletRequest request, HttpServletResponse response, String name) {
        if (findCookie(request, name) == null) { // Not by its value: TomEE clears that before it calls the mechanism on logout.
            return;
        }

        var cookie = new Cookie(name, "");
        cookie.setPath(request.getContextPath().isEmpty() ? ROOT : request.getContextPath());
        cookie.setMaxAge(0);
        cookie.setHttpOnly(true);
        cookie.setSecure(true);
        response.addCookie(cookie);
    }

    private static Cookie findCookie(HttpServletRequest request, String name) {
        var cookies = request.getCookies();

        if (cookies != null) {
            for (var cookie : cookies) {
                if (name.equals(cookie.getName())) {
                    return cookie;
                }
            }
        }

        return null;
    }

    private static HttpServletRequest unwrap(HttpServletRequest request) {
        var unwrapped = request;

        while (unwrapped instanceof ServletRequestWrapper wrapper && wrapper.getRequest() instanceof HttpServletRequest wrapped) {
            unwrapped = wrapped;
        }

        return unwrapped;
    }

}
