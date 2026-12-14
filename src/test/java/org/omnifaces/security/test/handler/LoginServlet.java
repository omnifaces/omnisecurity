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

import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;

/**
 * Logs in by the given email while the {@link TestHandler} routes it to the {@link TestMechanism}, and prints the outcome and the caller name, unless the
 * mechanism wrote the response.
 */
@WebServlet("/login")
public class LoginServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var status = authenticator.login(request, response, request.getParameter("email"), "password");

        if (status != AuthenticationStatus.SEND_CONTINUE) {
            response.getWriter().print(status.name() + " " + request.getRemoteUser());
        }
    }

}
