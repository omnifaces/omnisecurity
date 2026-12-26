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
package org.omnifaces.security.test.handler;

import java.io.IOException;
import java.net.URI;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates a user with the given email, and prints a password reset link for it, as {@code sendPasswordReset} creates it. With {@code mfa}, the user must have
 * MFA, so that OmniSecurity holds back its login.
 */
@WebServlet("/resetlink")
public class ResetLinkServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private UserService userService;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private TokenLinks tokenLinks;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        userService.create(email, passwords.hash("password"));

        if (Boolean.parseBoolean(request.getParameter("mfa"))) {
            userService.addGroup(email, User.MFA_GROUP);
        }

        response.getWriter().print(tokenLinks.create(LinkKind.PASSWORD_RESET, email).map(URI::toString).orElse(""));
    }

}
