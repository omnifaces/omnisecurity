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

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.SecurityUser;

/**
 * Prints a new hash of the {@code password} parameter, or the stored password hash of the user with the {@code email} parameter.
 */
@WebServlet("/passwordhash")
public class PasswordHashServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private UserService userService;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        response.getWriter().print(
            email == null
                ? passwords.hash(request.getParameter("password"))
                : userService.findByEmail(email).map(SecurityUser::getPasswordHash).orElseThrow()
        );
    }

}
