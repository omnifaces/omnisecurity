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
package org.omnifaces.security.test.provider;

import java.io.IOException;
import java.util.function.Supplier;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.test.app.ExternalLoginService;
import org.omnifaces.security.test.app.MessagePrinter;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;
import org.omnifaces.security.test.emailverification.BlockingUserService;

/**
 * Creates and changes the user of the {@code email} parameter as the application would, and calls {@link SecurityAuthenticator}. Prints the outcome.
 */
@WebServlet(
    { "/create", "/createunverified", "/require", "/forbidsetup", "/block", "/delete", "/start", "/starturi", "/status", "/login", "/code",
        "/setup", "/enable", "/logout", "/pendinglink", "/confirm", "/cancel", "/link", "/linked", "/linkdirectly", "/linkable", "/unlink", "/createreset",
        "/reset", "/verify" }
)
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final String PASSWORD = "secret";
    static final String NONE = "NONE";

    @Inject
    private UserService userService;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private ExternalLoginService externalLogins;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var password = request.getParameter("password");
        var provider = request.getParameter("provider");
        var token = request.getParameter("token");
        var code = request.getParameter("code");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/create" -> userService.create(email, passwords.hash(PASSWORD));
            case "/createunverified" -> userService.create(email, false, passwords.hash(PASSWORD));
            case "/require" -> userService.addGroup(email, User.MFA_GROUP);
            case "/forbidsetup" -> userService.addGroup(email, User.NO_MFA_SETUP_GROUP);
            case "/block" -> userService.addGroup(email, BlockingUserService.BLOCKED);
            case "/delete" -> userService.delete(email);
            case "/start" -> authenticator.loginByProvider(provider, request.getParameter("rememberMe") != null);
            case "/starturi" -> writer.print(authenticator.createProviderLoginURI(provider, false));
            case "/status" -> writer.print(authenticator.consumeProviderStatus().map(Enum::name).orElse(NONE));
            case "/login" -> printUnless(authenticator.loginAndRedirect(email, password), response);
            case "/code" -> printUnless(authenticator.loginByCodeAndRedirect(code), response);
            case "/setup" -> writer.print(authenticator.getTotpSetup().orElseThrow().getUri());
            case "/enable" -> writer.print(String.join(",", authenticator.enableMfa(password, code)));
            case "/logout" -> authenticator.logout();
            case "/pendinglink" -> writer.print(authenticator.getProviderLink().map(link -> link.getProvider() + " " + link.getEmail()).orElse(NONE));
            case "/confirm" -> writer.print(authenticator.confirmProviderLink());
            case "/cancel" -> authenticator.cancelProviderLink();
            case "/link" -> printUnless(authenticator.linkProvider(provider, password), response);
            case "/linked" -> writer.print(String.join(",", authenticator.getLinkedProviders()));
            case "/linkable" -> writer.print(valueOrMessage(() -> authenticator.isProviderLinkable(provider)));
            case "/linkdirectly" -> externalLogins.linkExternalLogin((User) authenticator.getUser().orElseThrow(), provider, email);
            case "/unlink" -> writer.print(valueOrMessage(() -> {
                authenticator.unlinkProvider(provider);
                return "";
            }));
            case "/createreset" -> writer.print(tokenLinks.create(LinkKind.PASSWORD_RESET, email).orElseThrow());
            case "/reset" -> writer.print(authenticator.resetPassword(token, password));
            case "/verify" -> writer.print(authenticator.verifyEmail(token));
            default -> throw new IllegalArgumentException(request.getServletPath());
        }

        MessagePrinter.print(request, response, authenticator);
    }

    private static Object valueOrMessage(Supplier<Object> action) {
        try {
            return action.get();
        }
        catch (IllegalArgumentException e) {
            return e.getMessage();
        }
    }

    private static void printUnless(boolean handled, HttpServletResponse response) throws IOException {
        if (!handled) {
            response.getWriter().print(handled);
        }
    }

}
