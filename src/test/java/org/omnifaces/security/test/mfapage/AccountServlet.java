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
package org.omnifaces.security.test.mfapage;

import java.io.IOException;

import jakarta.inject.Inject;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates the user of the {@code email} parameter, and calls {@link SecurityAuthenticator}. Prints the outcome, unless it redirects. A GET prints the path.
 */
@WebServlet(
    { "/create", "/require", "/unverify", "/verify", "/createlink", "/failonce", "/totpkey", "/missing", "/storedsecret", "/changepasswordonce", "/login",
        "/code", "/setup", "/enable",
        "/recoverycodes", "/open",
        "/user/whoami", "/user/other" }
)
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final String PASSWORD = "secret";
    static final String REFUSED = "REFUSED";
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
    private FailingTokenService tokenService;

    @Inject
    private HalfMfaUserService halfMfaUserService;

    @Inject
    private TotpKey totpKey;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        response.getWriter().print(request.getServletPath() + " " + request.getRemoteUser());
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        var email = request.getParameter("email");
        var code = request.getParameter("code");

        switch (request.getServletPath()) {
            case "/create" -> userService.create(email, passwords.hash(PASSWORD));
            case "/createlink" -> response.getWriter().print(tokenLinks.create(LinkKind.valueOf(request.getParameter("kind")), email).orElseThrow());
            case "/unverify" -> userService.markEmailUnverified(email);
            case "/verify" -> response.getWriter().print(authenticator.verifyEmail(request.getParameter("token")));
            case "/require" -> userService.addGroup(email, User.MFA_GROUP);
            case "/changepasswordonce" -> tokenService.changePasswordOnce(passwords.hash(PASSWORD));
            case "/totpkey" -> totpKey.setValue(request.getParameter("value"));
            case "/missing" -> halfMfaUserService.setMissing(HalfMfaUserService.Part.valueOf(request.getParameter("part")));
            case "/storedsecret" -> response.getWriter().print(userService.findByEmail(email).orElseThrow().getTotpSecret());
            case "/failonce" ->
                tokenService.failOnce(SecurityTokenType.valueOf(request.getParameter("type")), Boolean.parseBoolean(request.getParameter("checked")));
            case "/login" -> printIfRefused(
                response, authenticator.loginAndRedirect(email, request.getParameter("password"), Boolean.parseBoolean(request.getParameter("rememberMe")))
            );
            case "/code" -> printIfRefused(response, authenticator.loginByCodeAndRedirect(code));
            case "/setup" -> response.getWriter().print(authenticator.getTotpSetup().map(setup -> setup.getUri().toString()).orElse(NONE));
            case "/enable" -> response.getWriter().print(String.join(",", authenticator.enableMfa(PASSWORD, code)));
            case "/recoverycodes" -> response.getWriter().print(String.join(",", authenticator.replaceRecoveryCodes(code)));
            default -> throw new IllegalArgumentException(request.getServletPath());
        }
    }

    private static void printIfRefused(HttpServletResponse response, boolean handled) throws IOException {
        if (!handled) {
            response.getWriter().print(REFUSED);
        }
    }

}
