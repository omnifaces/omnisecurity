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

import java.io.Serializable;
import java.time.Duration;
import java.time.Instant;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityUser;

/**
 * A login whose first step, by password, link or provider, succeeded, and which waits in the session for its second step. Nobody is logged in by it.
 *
 * @param callerUniqueId The caller unique ID of the user.
 * @param byPassword Whether the first step was the password, so that the login ends when {@link LoginFailures} blocks it.
 * @param rememberMe Whether the login lasts beyond the session.
 * @param setup Whether the second step is to set up MFA, rather than to enter a code.
 * @param stamp The stamp of the user after the first step, see {@link SessionLoginInterceptor#stampOf(SecurityUser)}.
 * @param expires When the login no longer waits.
 */
record PendingLogin(String callerUniqueId, boolean byPassword, boolean rememberMe, boolean setup, String stamp, Instant expires) implements Serializable {

    private static final String KEY = PendingLogin.class.getName();
    private static final String STARTED_KEY = KEY + ".STARTED";
    private static final String REFUSED_KEY = KEY + ".REFUSED";

    /**
     * Keeps a login of the given user in the session of the given request, with a new session ID, and marks the request, see
     * {@link #isStarted(HttpServletRequest)}.
     */
    static void start(HttpServletRequest request, SecurityUser user, boolean byPassword, boolean rememberMe, Duration maxAge) {
        var pending = new PendingLogin(
            user.getCallerUniqueId(), byPassword, rememberMe, needsSetup(user), SessionLoginInterceptor.stampOf(user), Instant.now().plus(maxAge)
        );
        Sessions.createWithNewId(request, KEY, pending);
        request.setAttribute(STARTED_KEY, Boolean.TRUE);
    }

    /**
     * Returns whether the given request did the first step of a login which now waits for its second step.
     */
    static boolean isStarted(HttpServletRequest request) {
        return request.getAttribute(STARTED_KEY) != null;
    }

    /**
     * Marks the given request: the first step of its login succeeded, but {@link #refuses(SecurityUser)} the user.
     */
    static void markRefused(HttpServletRequest request) {
        request.setAttribute(REFUSED_KEY, Boolean.TRUE);
    }

    /**
     * Returns whether the first step of a login in the given request succeeded, but {@link #refuses(SecurityUser)} the user.
     */
    static boolean isRefused(HttpServletRequest request) {
        return request.getAttribute(REFUSED_KEY) != null;
    }

    /**
     * Returns the login which waits in the session of the given request, if any, unless it expired, the caller is logged in, or it began in another request
     * after the given one started, see {@link Sessions#isOwn(HttpServletRequest)}.
     */
    static Optional<PendingLogin> find(HttpServletRequest request) {
        return Sessions.find(request, KEY, PendingLogin.class)
            .filter(pending -> request.getRemoteUser() == null && Sessions.isOwn(request) && Instant.now().isBefore(pending.expires()));
    }

    /**
     * Forgets the login which waits in the session of the given request, if any, and the marks of the request.
     */
    static void forget(HttpServletRequest request) {
        Sessions.remove(request, KEY);

        request.removeAttribute(STARTED_KEY);
        request.removeAttribute(REFUSED_KEY);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether a login of the given user needs a second step: to enter a code, or to set up MFA.
     */
    static boolean isNeeded(SecurityUser user) {
        return user.getTotpSecret() != null || user.isMfaRequired();
    }

    /**
     * Returns whether a login of the given user is refused after its first step: it must have MFA and has none, and may not set it up at login.
     */
    static boolean refuses(SecurityUser user) {
        return needsSetup(user) && !user.isMfaSetupAllowedAtLogin();
    }

    /**
     * Returns whether the given user must have MFA, and has none.
     */
    static boolean needsSetup(SecurityUser user) {
        return user.getTotpSecret() == null && user.isMfaRequired();
    }

}
