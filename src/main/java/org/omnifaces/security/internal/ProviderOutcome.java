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

import org.omnifaces.security.SecurityProviderStatus;

/**
 * How a login by a provider ended, which the session keeps for the page to which the callback redirects.
 *
 * @param status The status.
 * @param expires When the page is taken to be never shown.
 */
public record ProviderOutcome(SecurityProviderStatus status, Instant expires) implements Serializable {

    private static final String KEY = ProviderOutcome.class.getName();
    private static final Duration MAX_AGE = Duration.ofMinutes(1);

    /**
     * Keeps the given status in the session of the given request.
     *
     * @param request The request.
     * @param status The status.
     */
    static void save(HttpServletRequest request, SecurityProviderStatus status) {
        request.getSession().setAttribute(KEY, new ProviderOutcome(status, Instant.now().plus(MAX_AGE)));
    }

    /**
     * Keeps the given status in the session of the current request.
     *
     * @param status The status.
     */
    public static void save(SecurityProviderStatus status) {
        save(CurrentExchange.request(), status);
    }

    /**
     * Returns the status which the session of the given request keeps, if any, and forgets it.
     *
     * @param request The request.
     * @return The status, if any.
     */
    public static Optional<SecurityProviderStatus> consume(HttpServletRequest request) {
        var session = request.getSession(false);

        if (session == null || !(session.getAttribute(KEY) instanceof ProviderOutcome outcome)) {
            return Optional.empty();
        }

        session.removeAttribute(KEY);
        return Optional.of(outcome).filter(found -> Instant.now().isBefore(found.expires())).map(ProviderOutcome::status);
    }

}
