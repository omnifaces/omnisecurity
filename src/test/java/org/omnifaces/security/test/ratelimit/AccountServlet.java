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
package org.omnifaces.security.test.ratelimit;

import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.test.app.MessagePrinter;
import org.omnifaces.security.test.app.UserService;

/**
 * Signs up, logs in, sends a magic link, logs in by a magic link, changes the password, sends a password reset link, resets the password, or turns MFA on and
 * off and logs in by its code, by {@link SecurityAuthenticator}, and prints the outcome; or sets the {@link Limits#getClient()}.
 */
@WebServlet(
    { "/signup", "/login", "/send", "/use", "/changepassword", "/sendreset", "/sendverification", "/reset", "/setup", "/enable", "/code", "/disable",
        "/provider", "/verified",
        "/limits" }
)
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private UserService userService;

    @Inject
    private Limits limits;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/signup" -> {
                var created = new AtomicBoolean();
                var allowed = authenticator.signUp(request.getParameter("email"), request.getParameter("password"), (email, passwordHash) -> {
                    userService.create(email, false, passwordHash);
                    created.set(true);
                    return true;
                });
                writer.print(allowed + " " + created);
            }
            case "/login" -> writer.print(authenticator.login(request.getParameter("email"), request.getParameter("password")).name());
            case "/send" -> writer.print(authenticator.sendMagicLink(request.getParameter("email")));
            case "/use" -> writer.print(authenticator.loginByMagicLink(request.getParameter("token")).name());
            case "/changepassword" -> writer.print(authenticator.changePassword(request.getParameter("current"), request.getParameter("password")));
            case "/sendreset" -> writer.print(authenticator.sendPasswordReset(request.getParameter("email")));
            case "/sendverification" -> writer.print(authenticator.sendEmailVerification(request.getParameter("email")));
            case "/reset" -> writer.print(authenticator.resetPassword(request.getParameter("token"), request.getParameter("password")));
            case "/setup" -> writer.print(authenticator.getTotpSetup().orElseThrow().getUri());
            case "/enable" -> writer.print(String.join(",", authenticator.enableMfa(request.getParameter("current"), request.getParameter("code"))));
            case "/code" -> writer.print(authenticator.loginByCode(request.getParameter("code")).name());
            case "/disable" -> writer.print(authenticator.disableMfa(request.getParameter("code")));
            case "/provider" -> writer.print(authenticator.createProviderLoginURI("custom", false));
            case "/verified" ->
                writer.print(authenticator.loginVerifiedUser(userService.findByEmail(request.getParameter("email")).orElseThrow(), false).name());
            case "/limits" -> limits.setClient(request.getParameter("client"));
            default -> throw new IllegalArgumentException(request.getServletPath());
        }

        MessagePrinter.print(request, response, authenticator);
    }

}
