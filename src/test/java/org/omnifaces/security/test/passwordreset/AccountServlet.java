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
package org.omnifaces.security.test.passwordreset;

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
 * Signs up, creates links as the {@code send} methods do without mailing them, uses them, logs in, and sets whether links log in.
 */
@WebServlet(
    { "/signup", "/changeemail", "/deletecredentials", "/link", "/reset", "/verifyemail", "/status", "/login", "/verified", "/linklogin", "/failstore",
        "/revoke" }
)
public class AccountServlet extends HttpServlet {

    public static final String REFUSED = "refused";

    private static final long serialVersionUID = 1L;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private UserService userService;

    @Inject
    private LinkLogin linkLogin;

    @Inject
    private FailingUserService failingUserService;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().print(userService.findByEmail(request.getParameter("email")).map(User::isEmailVerified).orElseThrow());
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var token = request.getParameter("token");
        var password = request.getParameter("password");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/signup" ->
                userService.create(email, Boolean.parseBoolean(request.getParameter("verified")), passwords.hash(TestUsers.PASSWORD), TestUsers.ROLE);
            case "/changeemail" -> userService.changeEmail(email, request.getParameter("newEmail"));
            case "/deletecredentials" -> userService.deleteCredentials(email);
            case "/link" -> writer.print(tokenLinks.create(LinkKind.valueOf(request.getParameter("kind")), email).map(URI::toString).orElse(""));
            case "/reset" -> writer.print(reset(token, password));
            case "/verifyemail" -> writer.print(authenticator.verifyEmail(token));
            case "/status" -> writer.print(authenticator.loginByMagicLink(token).name());
            case "/failstore" -> {
                failingUserService.setFailing(Boolean.parseBoolean(request.getParameter("failing")));
                failingUserService.setUncommittable(Boolean.parseBoolean(request.getParameter("uncommittable")));
            }
            case "/revoke" -> authenticator.revokeLogins(userService.findByEmail(email).orElseThrow());
            case "/linklogin" -> {
                linkLogin.setPasswordReset(Boolean.parseBoolean(request.getParameter("passwordReset")));
                linkLogin.setEmailVerification(Boolean.parseBoolean(request.getParameter("emailVerification")));
            }
            default -> writer.print(authenticator.login(email, password, Boolean.parseBoolean(request.getParameter("rememberMe"))).name());
        }
    }

    /**
     * Returns the message of the given exception or of its first cause which has the message of {@link FailingUserService}, else the exception itself.
     */
    private static String failureOf(Throwable exception) {
        for (var cause = exception; cause != null; cause = cause.getCause()) {
            if (FailingUserService.FAILURE.equals(cause.getMessage())) {
                return cause.getClass().getSimpleName() + ": " + cause.getMessage() + " (wrapped " + (cause != exception) + ")";
            }
        }

        return exception.toString();
    }

    private String reset(String token, String password) {
        try {
            return String.valueOf(authenticator.resetPassword(token, password));
        }
        catch (IllegalArgumentException e) {
            return REFUSED;
        }
        catch (RuntimeException e) {
            return failureOf(e);
        }
    }

}
