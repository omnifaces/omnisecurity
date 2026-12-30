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

import java.io.IOException;
import java.util.EnumSet;
import java.util.Optional;
import java.util.Set;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.SessionTrackingMode;
import jakarta.servlet.http.HttpFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Keeps the request and response of the current thread, so that {@code SecurityAuthenticator} needs no parameters for them. {@link SecurityInitializer} maps it
 * on all dispatches twice: before the declared filters, so that a filter which handles the request itself, as some web frameworks do, finds an exchange; and
 * after them, so that a servlet and what it calls see the request and response as those filters wrapped them. A FORWARD or INCLUDE keeps an exchange which
 * passed the declared filters; a FORWARD by a declared filter, e.g. a URL rewrite filter, gets its own. Before the declared filters, it lets
 * {@link CrossSiteRequests} refuse a cross-site request, {@link LinkOpener} handle a request which opens a link with a token, and {@link ProviderLogins} the
 * callback of a provider, with the exchange set.
 */
public final class CurrentExchange extends HttpFilter {

    private static final long serialVersionUID = 1L;
    private static final ThreadLocal<Exchange> CURRENT = new ThreadLocal<>();
    private static final Set<DispatcherType> KEPT_BY = EnumSet.of(DispatcherType.FORWARD, DispatcherType.INCLUDE);
    static final String NO_REQUEST = "OmniSecurity finds no current request: call it in the thread of a request, from a filter, a servlet, a Jakarta REST"
        + " resource or a Faces action; not from a request listener, an authentication mechanism which the container calls before the filter chain, a"
        + " #{...} value of @SecurityConfig which is evaluated before the login of the request, or another thread."
        + SecuritySettings.ABSOLUTE_ORDERING_HINT;

    static final String URL_TRACKING = "OmniSecurity needs the session ID by cookie only, because a URL leaks it."
        + " Do not call ServletContext#setSessionTrackingModes with SessionTrackingMode.URL.";

    private final boolean afterDeclaredFilters;

    private record Exchange(HttpServletRequest request, HttpServletResponse response, boolean filtered) {
    }

    /**
     * Creates the filter.
     *
     * @param afterDeclaredFilters Whether it is mapped after the declared filters, so that its exchange holds the request and response as they wrapped them.
     */
    CurrentExchange(boolean afterDeclaredFilters) {
        this.afterDeclaredFilters = afterDeclaredFilters;
    }

    @Override
    public void init() {
        if (getServletContext().getEffectiveSessionTrackingModes().contains(SessionTrackingMode.URL)) {
            throw new IllegalStateException(URL_TRACKING);
        }

        if (afterDeclaredFilters && Expression.FACES_AVAILABLE && SecuritySettings.of(getServletContext()).hasProviders()) {
            ProviderMessages.register(getServletContext());
        }
    }

    @Override
    protected void doFilter(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws IOException, ServletException {
        var previous = CURRENT.get();

        if (previous != null && previous.filtered() && KEPT_BY.contains(request.getDispatcherType())) {
            chain.doFilter(request, response);
            return;
        }

        Sessions.rememberEpoch(request);
        CURRENT.set(new Exchange(request, response, afterDeclaredFilters));

        try {
            if (afterDeclaredFilters || !isHandled(request, response)) {
                chain.doFilter(request, response);
            }
        }
        finally {
            if (previous == null) {
                CURRENT.remove();
            }
            else {
                CURRENT.set(previous);
            }
        }
    }

    /**
     * Returns the request of the current thread.
     *
     * @return The request of the current thread.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static HttpServletRequest request() {
        return current().request();
    }

    /**
     * Returns the request of the current thread, if it handles one.
     *
     * @return The request of the current thread, if any.
     */
    public static Optional<HttpServletRequest> findRequest() {
        return Optional.ofNullable(CURRENT.get()).map(Exchange::request);
    }

    /**
     * Returns the response of the current thread.
     *
     * @return The response of the current thread.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static HttpServletResponse response() {
        return current().response();
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static boolean isHandled(HttpServletRequest request, HttpServletResponse response) throws IOException {
        return switch (request.getDispatcherType()) {
            case REQUEST -> CrossSiteRequests.refuse(request, response) || ProviderLogins.open(request, response) || LinkOpener.open(request, response);
            case ERROR -> CrossSiteRequests.refuse(request, response);
            default -> false;
        };
    }

    private static Exchange current() {
        var exchange = CURRENT.get();

        if (exchange == null) {
            throw new IllegalStateException(NO_REQUEST);
        }

        return exchange;
    }

}
