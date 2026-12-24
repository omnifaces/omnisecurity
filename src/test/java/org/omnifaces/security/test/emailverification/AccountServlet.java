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
package org.omnifaces.security.test.emailverification;

import java.io.IOException;
import java.net.URI;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Signs up, creates links as {@code sendMagicLink} and {@code sendEmailVerification} do without mailing them, verifies emails, resets passwords, blocks users
 * and logs in.
 */
@WebServlet(
    { "/signup", "/signupbymethod", "/signuprace", "/block", "/reset", "/unverify", "/changeemail", "/verificationlink", "/magiclink", "/verifyemail",
        "/status", "/login", "/verified" }
)
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private UserService userService;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().print(userService.findByEmail(request.getParameter("email")).map(User::isEmailVerified).orElseThrow());
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var token = request.getParameter("token");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/signup" -> {
                var verified = Boolean.parseBoolean(request.getParameter("verified"));
                userService.create(email, verified, passwords.hash(TestUsers.PASSWORD), TestUsers.ROLE);
                authenticator.sendEmailVerification(email);
            }
            case "/signupbymethod" -> writer.print(authenticator.signUp(email, request.getParameter("password"), (normalizedEmail, passwordHash) -> {
                userService.create(normalizedEmail, false, passwordHash, TestUsers.ROLE);
                return true;
            }));
            case "/signuprace" -> writer.print(authenticator.signUp(email, request.getParameter("password"), (normalizedEmail, passwordHash) -> {
                userService.create(normalizedEmail, false, passwordHash, TestUsers.ROLE);
                userService.create(normalizedEmail, false, passwordHash, TestUsers.ROLE);
                return true;
            }));
            case "/block" -> userService.addGroup(email, BlockingUserService.BLOCKED);
            case "/reset" -> writer.print(authenticator.resetPassword(token, request.getParameter("password")));
            case "/unverify" -> userService.markEmailUnverified(email);
            case "/changeemail" -> userService.changeEmail(email, request.getParameter("newEmail"));
            case "/verificationlink" -> writer.print(tokenLinks.create(LinkKind.EMAIL_VERIFICATION, email).map(URI::toString).orElse(""));
            case "/magiclink" -> writer.print(tokenLinks.create(LinkKind.MAGIC_LINK, email).map(URI::toString).orElse(""));
            case "/verifyemail" -> writer.print(authenticator.verifyEmail(token));
            case "/status" -> writer.print(authenticator.loginByMagicLink(token).name());
            default ->
                writer.print(authenticator.login(email, request.getParameter("password"), Boolean.parseBoolean(request.getParameter("rememberMe"))).name());
        }
    }

}
