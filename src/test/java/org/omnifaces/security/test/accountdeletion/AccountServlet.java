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
package org.omnifaces.security.test.accountdeletion;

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
 * Creates users, logs in, and deletes the account.
 */
@WebServlet(
    { "/create", "/login", "/loginverified", "/request", "/deletable", "/delete", "/changepassword", "/revoke", "/requestemail", "/changeemail", "/setup",
        "/enable", "/exists", "/keep", "/inuse", "/user/whoami" }
)
public class AccountServlet extends HttpServlet {

    static final String PASSWORD = "secret";
    static final String NONE = "none";

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private UserService userService;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().print(authenticator.getUser().map(user -> user.getEmail()).orElse(NONE));
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var password = request.getParameter("password");
        var token = request.getParameter("token");
        var code = request.getParameter("code");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/create" -> userService.create(email, password == null ? null : passwords.hash(password));
            case "/exists" -> writer.print(userService.findByEmail(email).isPresent());
            case "/keep" -> userService.addGroup(email, MarkingUserService.KEPT);
            case "/inuse" -> writer.print(userService.isEmailInUse(email));
            case "/loginverified" -> writer.print(authenticator.loginVerifiedUser(userService.findByEmail(email).orElseThrow(), false).name());
            case "/request" -> writer.print(code == null ? authenticator.sendAccountDeletion(password) : authenticator.sendAccountDeletion(password, code));
            case "/deletable" -> writer.print(authenticator.isAccountDeletable(token));
            case "/delete" -> writer.print(authenticator.deleteAccount(token));
            case "/changepassword" -> writer.print(authenticator.changePassword(password, request.getParameter("newPassword")));
            case "/revoke" -> authenticator.revokeLogins(userService.findByEmail(email).orElseThrow());
            case "/requestemail" -> writer.print(authenticator.sendEmailChange(password, email));
            case "/changeemail" -> writer.print(authenticator.changeEmail(token));
            case "/setup" -> writer.print(authenticator.getTotpSetup().orElseThrow().getUri());
            case "/enable" -> writer.print(!authenticator.enableMfa(password, code).isEmpty());
            default -> writer.print(authenticator.login(email, password, Boolean.parseBoolean(request.getParameter("rememberMe"))).name());
        }

        MessagePrinter.print(request, response, authenticator);
    }

}
