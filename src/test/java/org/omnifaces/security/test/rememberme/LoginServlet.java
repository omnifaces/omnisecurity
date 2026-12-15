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
package org.omnifaces.security.test.rememberme;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;

/**
 * Logs in by email and password, with remember me when the {@code rememberMe} parameter is {@code true}, and logs out on {@code /logout}. Prints the status.
 * With the {@code logout} parameter {@code true}, it logs out again after login, in the same request.
 */
@WebServlet({ "/login", "/logout" })
public class LoginServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if ("/logout".equals(request.getServletPath())) {
            authenticator.logout();
            return;
        }

        var rememberMe = Boolean.parseBoolean(request.getParameter("rememberMe"));
        response.getWriter().print(authenticator.login(request.getParameter("email"), request.getParameter("password"), rememberMe).name());

        if (Boolean.parseBoolean(request.getParameter("logout"))) {
            authenticator.logout();
        }
    }

}
