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
package org.omnifaces.security.test.mfanotokenstore;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates a user, logs it in, and prints the URI of its MFA setup, or the message of the exception.
 */
@WebServlet("/setup")
public class SetupServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    private static final String EMAIL = "user@example.com";
    private static final String PASSWORD = "secret";

    @Inject
    private UserService userService;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        userService.create(EMAIL, passwords.hash(PASSWORD));
        authenticator.login(EMAIL, PASSWORD);

        try {
            response.getWriter().print(authenticator.getTotpSetup().orElseThrow().getUri());
        }
        catch (IllegalStateException e) {
            response.getWriter().print(e.getMessage());
        }
    }

}
