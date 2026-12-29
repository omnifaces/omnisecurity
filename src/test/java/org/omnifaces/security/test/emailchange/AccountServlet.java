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
package org.omnifaces.security.test.emailchange;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.MessagePrinter;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates users, logs in, and changes the email and the password.
 */
@WebServlet(
    { "/create", "/login", "/loginverified", "/signup", "/request", "/allowed", "/find", "/change", "/findundo", "/undo", "/changepassword", "/sendreset",
        "/reset",
        "/revoke", "/setup", "/enable", "/mfa", "/user/whoami", "/user/landing" }
)
public class AccountServlet extends HttpServlet {

    static final String PASSWORD = "secret";
    static final String NONE = "none";
    static final String INVALID = "invalid";

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private UserService userService;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        if ("/mfa".equals(request.getServletPath())) {
            response.getWriter().print(authenticator.getUser().map(user -> user.getTotpSecret() != null).orElse(false));
            return;
        }

        response.getWriter().print(authenticator.getUser().map(user -> user.getCallerUniqueId() + " " + user.getEmail()).orElse(NONE));
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var password = request.getParameter("password");
        var token = request.getParameter("token");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/create" -> userService.create(email, password == null ? null : passwords.hash(password));
            case "/loginverified" -> writer.print(authenticator.loginVerifiedUser(userService.findByEmail(email).orElseThrow(), false).name());
            case "/request" -> writer.print(request(password, email, request.getParameter("code")));
            case "/find" -> writer.print(authenticator.getEmailChange(token).orElse(NONE));
            case "/change" -> writer.print(authenticator.changeEmail(token));
            case "/allowed" -> writer.print(authenticator.isEmailChangeAllowed());
            case "/findundo" -> writer.print(authenticator.getEmailChangeUndo(token).orElse(NONE));
            case "/undo" -> writer.print(authenticator.undoEmailChange(token, password));
            case "/signup" ->
                writer.print(authenticator.signUp(email, password, (newEmail, passwordHash) -> userService.create(newEmail, false, passwordHash) != null));
            case "/changepassword" -> writer.print(authenticator.changePassword(password, request.getParameter("newPassword")));
            case "/sendreset" -> authenticator.sendPasswordReset(email);
            case "/reset" -> writer.print(authenticator.resetPassword(token, password));
            case "/setup" -> writer.print(authenticator.getTotpSetup().orElseThrow().getUri());
            case "/enable" -> writer.print(!authenticator.enableMfa(password, request.getParameter("code")).isEmpty());
            case "/revoke" -> authenticator.revokeLogins(userService.findByEmail(email).orElseThrow());
            default -> writer.print(authenticator.login(email, password, Boolean.parseBoolean(request.getParameter("rememberMe"))).name());
        }

        MessagePrinter.print(request, response, authenticator);
    }

    private String request(String password, String newEmail, String code) {
        try {
            return String.valueOf(code == null ? authenticator.sendEmailChange(password, newEmail) : authenticator.sendEmailChange(password, newEmail, code));
        }
        catch (IllegalArgumentException e) {
            return INVALID;
        }
    }

}
