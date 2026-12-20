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
import java.util.Collections;
import java.util.Comparator;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

/**
 * An authorization which waits in the session for the callback of a provider. Its state, under which the session keeps it, binds the callback to the browser
 * which asked for it. The session keeps a few at a time, so that each of several tabs can log in.
 *
 * @param provider The name of the provider.
 * @param verifier The PKCE verifier.
 * @param rememberMe Whether the login lasts beyond the session.
 * @param linkTo The caller name of the logged-in user to link the login to, or {@code null} when it logs in.
 * @param returnURL The URL to return to after linking, or {@code null} when it logs in.
 * @param expires When the authorization no longer waits.
 */
record PendingAuthorization(String provider, String verifier, boolean rememberMe, String linkTo, String returnURL, Instant expires) implements Serializable {

    private static final String KEY_PREFIX = PendingAuthorization.class.getName() + ".";
    private static final Duration MAX_AGE = Duration.ofMinutes(10);
    private static final int MAX_PENDING = 5;

    /**
     * Returns a new authorization which logs in by the given provider.
     */
    static PendingAuthorization ofLogin(String provider, boolean rememberMe) {
        return new PendingAuthorization(provider, Tokens.generate(), rememberMe, null, null, Instant.now().plus(MAX_AGE));
    }

    /**
     * Returns a new authorization which links the login by the given provider to the user with the given caller name.
     */
    static PendingAuthorization ofLink(String provider, String callerName, String returnURL) {
        return new PendingAuthorization(provider, Tokens.generate(), false, callerName, returnURL, Instant.now().plus(MAX_AGE));
    }

    /**
     * Keeps this authorization in the session of the given request, in place of the oldest one when there are too many, and returns its state.
     */
    String start(HttpServletRequest request) {
        var session = request.getSession();
        var others = Collections.list(session.getAttributeNames()).stream()
            .filter(name -> name.startsWith(KEY_PREFIX))
            .sorted(Comparator.comparing((String name) -> expiresOf(session, name)).reversed())
            .toList();
        others.stream().skip(MAX_PENDING - 1L).forEach(session::removeAttribute);
        var state = Tokens.generate();
        session.setAttribute(KEY_PREFIX + state, this);
        return state;
    }

    /**
     * Returns the authorization with the given state which waits in the session of the given request for the given provider, if any, and forgets it.
     */
    static Optional<PendingAuthorization> consume(HttpServletRequest request, String provider, String state) {
        var session = request.getSession(false);

        if (session == null || state == null || !(session.getAttribute(KEY_PREFIX + state) instanceof PendingAuthorization pending)) {
            return Optional.empty();
        }

        session.removeAttribute(KEY_PREFIX + state);
        return Optional.of(pending).filter(found -> found.provider().equals(provider) && Instant.now().isBefore(found.expires()));
    }

    /**
     * Returns whether this authorization links the login to a logged-in user, rather than logs in.
     */
    boolean isLink() {
        return linkTo != null;
    }

    /**
     * Returns the type and the provider, without the verifier, so that a log of it does not leak it.
     */
    @Override
    public String toString() {
        return PendingAuthorization.class.getSimpleName() + "[" + provider + "]";
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static Instant expiresOf(HttpSession session, String name) {
        return session.getAttribute(name) instanceof PendingAuthorization pending ? pending.expires() : Instant.MIN;
    }

}
