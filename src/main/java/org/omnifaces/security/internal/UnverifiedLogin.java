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

import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityUser;

/**
 * Refuses a login of a user whose email is not verified, when {@link SecuritySettings#isEmailVerificationRequired()}: by password, by magic link, by a
 * provider, by a check of the application and by remember me. Marks a request in which a login failed only because of that after its first step succeeded, e.g.
 * the password matched; also one which must set up MFA, which always needs a verified email.
 */
public final class UnverifiedLogin {

    private static final String KEY = UnverifiedLogin.class.getName();

    private UnverifiedLogin() {
        throw new AssertionError();
    }

    /**
     * Returns whether a login of the given user in the given request is refused: its email is not verified, and verification is required.
     */
    static boolean refuses(HttpServletRequest request, SecurityUser user) {
        return !user.isEmailVerified() && SecuritySettings.of(request.getServletContext()).isEmailVerificationRequired();
    }

    /**
     * Returns whether a login of the given user by a link of the given kind in the given request is refused: the kind needs a verified email, and
     * {@link #refuses(HttpServletRequest, SecurityUser)}. A link of another kind verifies the email itself.
     */
    static boolean refuses(HttpServletRequest request, LinkKind kind, SecurityUser user) {
        return kind.needsVerifiedEmail() && refuses(request, user);
    }

    /**
     * Marks the given request: the first step of its login succeeded, and it failed only because the email is not verified.
     */
    static void mark(HttpServletRequest request) {
        request.setAttribute(KEY, Boolean.TRUE);
    }

    /**
     * Forgets the mark of the given request.
     */
    static void forget(HttpServletRequest request) {
        request.removeAttribute(KEY);
    }

    /**
     * Returns whether the first step of a login in the current request succeeded, and it failed only because the email is not verified.
     *
     * @return Whether a login in the current request failed only because the email is not verified.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static boolean isMarked() {
        return isMarked(CurrentExchange.request());
    }

    /**
     * Does what {@link #isMarked()} does, for the given request.
     */
    static boolean isMarked(HttpServletRequest request) {
        return request.getAttribute(KEY) != null;
    }

}
