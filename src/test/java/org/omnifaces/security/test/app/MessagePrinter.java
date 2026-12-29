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
package org.omnifaces.security.test.app;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;

/**
 * Prints {@link SecurityAuthenticator#getLastMessage()} after the outcome of a servlet, when the {@link #PARAMETER} asks for it.
 */
public final class MessagePrinter {

    public static final String PARAMETER = "message";

    private MessagePrinter() {
        throw new AssertionError();
    }

    public static void print(HttpServletRequest request, HttpServletResponse response, SecurityAuthenticator authenticator) throws IOException {
        if (request.getParameter(PARAMETER) != null) {
            response.getWriter()
                .print(authenticator.getLastMessage().map(message -> (message.isError() ? " error: " : " info: ") + message.getText()).orElse(" none"));
        }
    }

}
