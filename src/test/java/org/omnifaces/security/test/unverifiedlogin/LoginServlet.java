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
package org.omnifaces.security.test.unverifiedlogin;

import java.io.IOException;
import java.net.URI;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;

@WebServlet({ "/login", "/magiclink", "/status", "/setup", "/unverified" })
public class LoginServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private TokenLinks tokenLinks;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/magiclink" -> writer.print(tokenLinks.create(LinkKind.MAGIC_LINK, email).map(URI::toString).orElse(""));
            case "/status" -> writer.print(authenticator.loginByMagicLink(request.getParameter("token")).name());
            case "/setup" -> writer.print(authenticator.getTotpSetup().isPresent());
            case "/unverified" -> {
                var token = request.getParameter("token");

                if (token == null) {
                    authenticator.login(email, request.getParameter("password"));
                }
                else {
                    authenticator.loginByMagicLink(token);
                }

                writer.print(authenticator.isEmailNotVerified() + " " + authenticator.isMfaSetupPending());
            }
            default -> writer.print(
                authenticator.login(email, request.getParameter("password"), Boolean.parseBoolean(request.getParameter("rememberMe"))).name()
            );
        }
    }

}
