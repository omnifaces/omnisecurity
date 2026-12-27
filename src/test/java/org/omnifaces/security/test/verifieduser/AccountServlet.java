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
package org.omnifaces.security.test.verifieduser;

import java.io.IOException;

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
 * Creates and changes users, and logs one in as if the application verified it. With a {@code change}, the login gets the user as found before that change.
 */
@WebServlet(
    { "/create", "/login", "/loginandredirect", "/loginnobody", "/passwordlogin", "/forbidsetup", "/changepassword", "/setup", "/setupavailable", "/enable",
        "/disable",
        "/pending", "/user/whoami", "/user/other" }
)
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final String REFUSED = "REFUSED";
    static final String PASSWORD = "secret";
    static final String NONE = "NONE";

    /**
     * A change of the user right before the login.
     */
    enum Change {
        NONE,
        DELETE,
        UNVERIFY,
        REQUIRE_MFA,
        HAVE_MFA,
        RESET_PASSWORD
    }

    @Inject
    private UserService userService;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().print(request.getServletPath() + " " + request.getRemoteUser());
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var rememberMe = Boolean.parseBoolean(request.getParameter("rememberMe"));

        switch (request.getServletPath()) {
            case "/create" -> userService.create(email, passwords.hash(PASSWORD));
            case "/login" -> response.getWriter().print(authenticator.loginVerifiedUser(findAndChange(request, email), rememberMe));
            case "/loginandredirect" -> {
                if (!authenticator.loginVerifiedUserAndRedirect(findAndChange(request, email), rememberMe)) {
                    response.getWriter().print(REFUSED);
                }
            }
            case "/loginnobody" -> response.getWriter().print(authenticator.loginVerifiedUser(null, rememberMe));
            case "/passwordlogin" -> response.getWriter().print(authenticator.login(email, PASSWORD));
            case "/forbidsetup" -> userService.addGroup(email, User.NO_MFA_SETUP_GROUP);
            case "/changepassword" -> response.getWriter().print(authenticator.changePassword(PASSWORD, "new " + PASSWORD));
            case "/setup" -> response.getWriter().print(authenticator.getTotpSetup().map(setup -> setup.getUri().toString()).orElse(NONE));
            case "/setupavailable" -> response.getWriter().print(authenticator.isMfaSetupAvailable());
            case "/enable" -> response.getWriter().print(authenticator.enableMfa(PASSWORD, request.getParameter("code")).size());
            case "/disable" -> response.getWriter().print(authenticator.disableMfa(request.getParameter("code")));
            case "/pending" -> response.getWriter().print(authenticator.isMfaPending() + " " + authenticator.isMfaSetupPending());
            default -> throw new IllegalArgumentException(request.getServletPath());
        }
    }

    private User findAndChange(HttpServletRequest request, String email) {
        var user = userService.findByEmail(email).orElseThrow();

        switch (Change.valueOf(request.getParameter("change"))) {
            case DELETE -> userService.delete(email);
            case UNVERIFY -> userService.markEmailUnverified(email);
            case REQUIRE_MFA -> userService.addGroup(email, User.MFA_GROUP);
            case HAVE_MFA -> userService.createTotpSecret(user, "secret", 1);
            case RESET_PASSWORD -> userService.updatePasswordHash(user, passwords.hash("new " + PASSWORD));
            default -> {
            }
        }

        return user;
    }

}
