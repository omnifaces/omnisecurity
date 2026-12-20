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

import org.omnifaces.security.SecurityOAuthUser;
import org.omnifaces.security.SecurityUser;

/**
 * A login by a provider which is not linked yet, while a user has its email. It waits in the session until that user logs in in another way, and is then
 * offered for confirmation. It is never offered to a session which was logged in already: a stolen session could otherwise link a login of the thief.
 *
 * @param provider The name of the provider.
 * @param subject What identifies the user at the provider.
 * @param email The email of the user at the provider.
 * @param callerName The caller name of the user of the application with that email.
 * @param offered Whether that user logged in since.
 * @param expires When the login no longer waits.
 */
record PendingProviderLink(String provider, String subject, String email, String callerName, boolean offered, Instant expires) implements Serializable {

    private static final String KEY = PendingProviderLink.class.getName();
    private static final Duration MAX_AGE = Duration.ofMinutes(10);

    /**
     * Keeps the given login by the given provider in the session of the given request, until the given user logs in.
     */
    static void start(HttpServletRequest request, String provider, SecurityOAuthUser login, SecurityUser user) {
        new PendingProviderLink(provider, login.subject(), login.email(), user.getCallerName(), false, Instant.now().plus(MAX_AGE)).save(request);
    }

    /**
     * Keeps this login in the session of the given request.
     */
    void save(HttpServletRequest request) {
        request.getSession().setAttribute(KEY, this);
    }

    /**
     * Returns the login which waits in the session of the given request, if any.
     */
    static Optional<PendingProviderLink> find(HttpServletRequest request) {
        var session = request.getSession(false);
        return session != null && session.getAttribute(KEY) instanceof PendingProviderLink pending && Instant.now().isBefore(pending.expires())
            ? Optional.of(pending)
            : Optional.empty();
    }

    /**
     * Offers the login which waits in the session of the given request, if any, to the user who just logged in by the given request, if it is the one.
     */
    static void offer(HttpServletRequest request) {
        find(request).filter(pending -> pending.isFor(request))
            .ifPresent(
                pending -> new PendingProviderLink(pending.provider, pending.subject, pending.email, pending.callerName, true, pending.expires).save(request)
            );
    }

    /**
     * Returns the login which waits for a confirmation by the logged-in user of the given request, if any.
     */
    static Optional<PendingProviderLink> findOffered(HttpServletRequest request) {
        return find(request).filter(pending -> pending.offered() && pending.isFor(request));
    }

    /**
     * Forgets the login which waits in the session of the given request, if any.
     */
    static void forget(HttpServletRequest request) {
        var session = request.getSession(false);

        if (session != null) {
            session.removeAttribute(KEY);
        }
    }

    private boolean isFor(HttpServletRequest request) {
        return callerName.equals(request.getRemoteUser());
    }

    /**
     * Returns the type and the provider, without personal data.
     */
    @Override
    public String toString() {
        return PendingProviderLink.class.getSimpleName() + "[" + provider + "]";
    }

}
