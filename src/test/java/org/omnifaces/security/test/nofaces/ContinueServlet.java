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
package org.omnifaces.security.test.nofaces;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;

/**
 * Logs in by {@link SecurityAuthenticator#loginAndContinue} on {@code /continue/login}, and out by {@link SecurityAuthenticator#logoutAndContinue} on
 * {@code /continue/logout}.
 */
@WebServlet("/continue/*")
public class ContinueServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if ("/logout".equals(request.getPathInfo())) {
            authenticator.logoutAndContinue(request, response);
        }
        else if (!authenticator.loginAndContinue(request, response, request.getParameter("email"), request.getParameter("password"))) {
            response.getWriter().print("failed");
        }
    }

}
