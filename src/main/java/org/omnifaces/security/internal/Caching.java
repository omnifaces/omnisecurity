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

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Keeps responses which show a secret, or whose URL holds one, out of caches.
 */
public final class Caching {

    private static final Logger logger = Logger.getLogger(Caching.class.getName());

    private static final String CACHE_CONTROL = "Cache-Control";
    private static final String NO_STORE = "no-store";
    private static final String PROJECT_STAGE = "jakarta.faces.PROJECT_STAGE";
    private static final String DEVELOPMENT = "Development";
    private static final String TOO_LATE = "The response of %s is committed already, so it cannot get Cache-Control: no-store any more, and the browser may keep a"
        + " copy of the secret in it. Get the secret before the response is written, or set that header earlier, e.g. by the CacheControlFilter of OmniFaces.";

    private Caching() {
        throw new AssertionError();
    }

    /**
     * Forbids the browser and any proxy to store the given response, unless it forbids that already.
     *
     * @param request The request.
     * @param response The response.
     * @throws IllegalStateException When the response is committed already, in the Faces project stage {@code Development}, by its context parameter in
     * {@code web.xml}. In any other stage, and without Faces, it logs a warning instead, so that the user can go on.
     */
    public static void forbid(HttpServletRequest request, HttpServletResponse response) {
        if (isForbidden(response)) {
            return;
        }

        if (!response.isCommitted()) {
            response.setHeader(CACHE_CONTROL, NO_STORE);
            return;
        }

        var tooLate = String.format(TOO_LATE, request.getServletPath());

        if (DEVELOPMENT.equals(request.getServletContext().getInitParameter(PROJECT_STAGE))) {
            throw new IllegalStateException(tooLate);
        }

        logger.warning(tooLate);
    }

    private static boolean isForbidden(HttpServletResponse response) {
        return response.getHeaders(CACHE_CONTROL).stream().anyMatch(value -> value.toLowerCase(Locale.ROOT).contains(NO_STORE));
    }

}
