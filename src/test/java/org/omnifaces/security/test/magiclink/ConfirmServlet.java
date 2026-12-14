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
package org.omnifaces.security.test.magiclink;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;

/**
 * Logs in by the {@code token} parameter: on {@code /confirm} by {@link SecurityAuthenticator#loginByMagicLinkAndRedirect(String)}, which prints
 * {@link #FAILED} when it fails; on {@code /status} by {@link SecurityAuthenticator#loginByMagicLink(String)}, which prints the status. Logs in by email and
 * password with remember me on {@code /login}, and prints the status.
 */
@WebServlet({ "/confirm", "/status", "/login" })
public class ConfirmServlet extends HttpServlet {

    public static final String FAILED = "FAILED";

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var token = request.getParameter("token");

        switch (request.getServletPath()) {
            case "/confirm" -> {
                if (!authenticator.loginByMagicLinkAndRedirect(token)) {
                    response.getWriter().print(FAILED);
                }
            }
            case "/status" -> response.getWriter().print(authenticator.loginByMagicLink(token).name());
            default -> response.getWriter().print(authenticator.login(request.getParameter("email"), request.getParameter("password"), true).name());
        }
    }

}
