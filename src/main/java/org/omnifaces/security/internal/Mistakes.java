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

import java.util.logging.Logger;

import jakarta.servlet.ServletContext;

/**
 * Reports mistakes in the code of the application which a developer should notice, and which should not stop a user.
 */
final class Mistakes {

    private static final String PROJECT_STAGE = "jakarta.faces.PROJECT_STAGE";
    private static final String DEVELOPMENT = "Development";

    private Mistakes() {
        throw new AssertionError();
    }

    /**
     * Throws during development, and else logs a warning. It is development when the context parameter {@code jakarta.faces.PROJECT_STAGE} is
     * {@code Development}, or, without that parameter, when {@link SecuritySettings#isBaseURLOnLoopback()}.
     *
     * @throws IllegalStateException With the given message, during development.
     */
    static void report(ServletContext servletContext, Logger logger, String message) {
        if (isDevelopment(servletContext)) {
            throw new IllegalStateException(message);
        }

        logger.warning(message);
    }

    private static boolean isDevelopment(ServletContext servletContext) {
        var stage = servletContext.getInitParameter(PROJECT_STAGE);
        return stage == null ? SecuritySettings.of(servletContext).isBaseURLOnLoopback() : DEVELOPMENT.equals(stage);
    }

}
