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
package org.omnifaces.security.test.refreshloginonuserchange;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates and changes the user of the {@code email} parameter as the application would, logs in or changes the password by {@link SecurityAuthenticator}, and
 * logs out by {@link HttpServletRequest#logout()} alone. Prints the outcome.
 */
@WebServlet(
    { "/create", "/login", "/addadmin", "/removeadmin", "/sethash", "/unverify", "/delete", "/changepassword", "/refresh", "/caching", "/requestlogout",
        "/logout" }
)
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final String PASSWORD = "secret";
    static final String REFUSED = "REFUSED";

    @Inject
    private UserService userService;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private Refresh refresh;

    @Inject
    private Caching caching;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/create" -> userService.create(email, passwords.hash(PASSWORD));
            case "/login" ->
                writer.print(authenticator.login(email, request.getParameter("password"), Boolean.parseBoolean(request.getParameter("rememberMe"))).name());
            case "/addadmin" -> userService.addGroup(email, User.ADMIN_GROUP);
            case "/removeadmin" -> userService.removeGroup(email, User.ADMIN_GROUP);
            case "/sethash" -> userService.updatePasswordHash(userService.findByEmail(email).orElseThrow(), passwords.hash(request.getParameter("password")));
            case "/unverify" -> userService.markEmailUnverified(email);
            case "/delete" -> userService.delete(email);
            case "/changepassword" -> writer.print(changePassword(request.getParameter("current"), request.getParameter("password")));
            case "/refresh" -> refresh.setOn(Boolean.parseBoolean(request.getParameter("on")));
            case "/caching" -> {
                caching.setPrevented(Boolean.parseBoolean(request.getParameter("prevented")));
                caching.setStaticPath(request.getParameter("staticPath"));
            }
            case "/logout" -> authenticator.logout();
            case "/requestlogout" -> logout(request);
            default -> throw new IllegalArgumentException(request.getServletPath());
        }
    }

    private static void logout(HttpServletRequest request) {
        try {
            request.logout();
        }
        catch (ServletException e) {
            throw new IllegalStateException(e);
        }
    }

    private String changePassword(String currentPassword, String newPassword) {
        try {
            return String.valueOf(authenticator.changePassword(currentPassword, newPassword));
        }
        catch (IllegalStateException e) {
            return REFUSED;
        }
    }

}
