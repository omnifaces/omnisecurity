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

import static java.util.logging.Level.FINE;

import java.io.IOException;
import java.util.Set;
import java.util.logging.Logger;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityConfig;

/**
 * Refuses a cross-site request, when {@link SecurityConfig#refuseCrossSiteRequests()}. {@link CurrentExchange} calls it on every request, before the declared
 * filters, and also before an error page: some servers forward a refused POST to it as a POST, with its parameters.
 */
final class CrossSiteRequests {

    private static final Logger logger = Logger.getLogger(CrossSiteRequests.class.getName());

    private static final Set<String> SAFE_METHODS = Set.of("GET", "HEAD", "OPTIONS", "TRACE");
    private static final String FETCH_SITE = "Sec-Fetch-Site";
    private static final Set<String> OWN_SITES = Set.of("same-origin", "none");
    private static final String ORIGIN = "Origin";

    private CrossSiteRequests() {
        throw new AssertionError();
    }

    /**
     * Refuses the given request with status 403 when it is a cross-site request, and returns whether it did. In place of an error page, the response is empty.
     *
     * @param request The request.
     * @param response The response.
     * @return Whether the request is refused.
     * @throws IOException When the response cannot be sent.
     */
    static boolean refuse(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if (SAFE_METHODS.contains(request.getMethod())) {
            return false;
        }

        var settings = SecuritySettings.of(request.getServletContext());

        if (!settings.isRefuseCrossSiteRequests() || isAllowed(request, settings)) {
            return false;
        }

        logger.log(FINE, () -> "Refused a cross-site " + request.getMethod() + " from origin " + request.getHeader(ORIGIN));

        if (request.getDispatcherType() == DispatcherType.ERROR) {
            response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        }
        else {
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
        }

        return true;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static boolean isAllowed(HttpServletRequest request, SecuritySettings settings) {
        var site = request.getHeader(FETCH_SITE);

        if (site != null && OWN_SITES.contains(site)) {
            return true;
        }

        var origin = request.getHeader(ORIGIN);
        return origin == null ? site == null : settings.getAllowedOrigins().contains(origin);
    }

}
