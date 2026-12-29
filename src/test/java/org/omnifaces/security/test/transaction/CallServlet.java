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
package org.omnifaces.security.test.transaction;

import java.io.IOException;
import java.util.function.Supplier;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Calls {@link SecurityAuthenticator} without a transaction, within one, or after its commit, and prints what it returns or throws.
 */
@WebServlet({ "/without", "/within", "/aftercommit" })
public class CallServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final String REFUSED = "REFUSED";
    static final String DONE = "DONE";
    private static final String USER = "alice@example.com";
    private static final String LOGGED_IN_USER = "bob@example.com";
    private static final String PASSWORD = "secret";

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private UserService userService;

    @Inject
    private TransactionalService service;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var writer = response.getWriter();
        Supplier<String> call = () -> call(request.getParameter("method"));

        switch (request.getServletPath()) {
            case "/without" -> writer.print(call.get());
            case "/within" -> writer.print(service.within(call));
            case "/aftercommit" -> service.afterCommit(() -> writer.print(call.get()));
            default -> throw new IllegalArgumentException(request.getServletPath());
        }
    }

    private User findUser() {
        return userService.findByEmail(USER).orElseGet(() -> userService.create(USER, null));
    }

    private static String run(Runnable action) {
        action.run();
        return DONE;
    }

    private String call(String method) {
        try {
            return switch (method) {
                case "signUp" -> String.valueOf(authenticator.signUp("nobody@example.com", "secret", (email, passwordHash) -> false));
                case "login" -> authenticator.login("nobody@example.com", "secret").name();
                case "changePassword" -> String.valueOf(authenticator.changePassword("secret", "new secret"));
                case "revokeLogins" -> run(() -> authenticator.revokeLogins(findUser()));
                case "forgetRememberMe" -> run(() -> authenticator.forgetRememberMe(findUser()));
                case "sendEmailVerification" -> String.valueOf(authenticator.sendEmailVerification("nobody@example.com"));
                case "verifyEmail" -> String.valueOf(authenticator.verifyEmail("unknown"));
                case "sendPasswordReset" -> String.valueOf(authenticator.sendPasswordReset("nobody@example.com"));
                case "resetPassword" -> String.valueOf(authenticator.resetPassword("unknown", "new secret"));
                case "sendMagicLink" -> String.valueOf(authenticator.sendMagicLink("nobody@example.com"));
                case "loginByMagicLink" -> authenticator.loginByMagicLink("unknown").name();
                case "confirmProviderLink" -> String.valueOf(authenticator.confirmProviderLink());
                case "createProviderLinkURI" -> String.valueOf(authenticator.createProviderLinkURI("google", "secret"));
                case "unlinkProvider" -> run(() -> authenticator.unlinkProvider("google"));
                case "loginVerifiedUser" -> authenticator.loginVerifiedUser(null, false).name();
                case "loginByCode" -> authenticator.loginByCode("000000").name();
                case "enableMfa" -> String.valueOf(authenticator.enableMfa("000000"));
                case "disableMfa" -> String.valueOf(authenticator.disableMfa("000000"));
                case "replaceRecoveryCodes" -> String.valueOf(authenticator.replaceRecoveryCodes("000000"));
                case "loginUser" -> {
                    userService.create(LOGGED_IN_USER, passwords.hash(PASSWORD));
                    yield authenticator.login(LOGGED_IN_USER, PASSWORD).name();
                }
                case "getUser" -> String.valueOf(authenticator.getUser().isPresent());
                default -> throw new IllegalArgumentException(method);
            };
        }
        catch (IllegalStateException e) {
            return e.getMessage().contains("within a Jakarta transaction") ? REFUSED : e.toString();
        }
    }

}
