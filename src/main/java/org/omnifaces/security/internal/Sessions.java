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

/**
 * Helpers for the HTTP session.
 */
public final class Sessions {

    private Sessions() {
        throw new AssertionError();
    }

    /**
     * Gives the session of the given request a new ID, when it has a session, so that an ID which leaked before is of no use.
     *
     * @param request The request.
     */
    public static void changeIdIfAny(HttpServletRequest request) {
        if (request.getSession(false) != null) {
            request.changeSessionId();
        }
    }

}
