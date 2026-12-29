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
package org.omnifaces.security.test.mfa;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.util.Base64;
import java.util.List;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.test.app.MessagePrinter;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates and changes the user of the {@code email} parameter as the application would, and calls {@link SecurityAuthenticator}. Prints the outcome.
 */
@WebServlet(
    { "/create", "/require", "/forbidsetup", "/sethash", "/unverify", "/createlink", "/login", "/link", "/verify", "/reset", "/code", "/pending", "/setup",
        "/setupavailable",
        "/latesetup", "/enable", "/disable", "/recoverycodes", "/changepassword", "/authenticate", "/logout" }
)
public class AccountServlet extends HttpServlet {

    private static final long serialVersionUID = 1L;

    static final String PASSWORD = "secret";
    static final String OUTDATED = "outdated";
    static final String PENDING = "PENDING";
    static final String SETUP_PENDING = "SETUP_PENDING";
    static final String SETUP_REFUSED = " SETUP_REFUSED";
    static final String NONE = "NONE";
    private static final int OUTDATED_ITERATIONS = 2_048;
    private static final int HASH_BITS = 256;
    private static final String ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final byte[] SALT = new byte[32];

    @Inject
    private UserService userService;

    @Inject
    private SecurityPasswords passwords;

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private TokenLinks tokenLinks;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException, ServletException {
        var email = request.getParameter("email");
        var password = request.getParameter("password");
        var token = request.getParameter("token");
        var code = request.getParameter("code");
        var writer = response.getWriter();

        switch (request.getServletPath()) {
            case "/create" -> userService.create(email, true, hash(password));
            case "/require" -> userService.addGroup(email, User.MFA_GROUP);
            case "/forbidsetup" -> userService.addGroup(email, User.NO_MFA_SETUP_GROUP);
            case "/sethash" -> userService.updatePasswordHash(userService.findByEmail(email).orElseThrow(), hash(password));
            case "/unverify" -> userService.markEmailUnverified(email);
            case "/createlink" -> writer.print(tokenLinks.create(LinkKind.valueOf(request.getParameter("kind")), email).orElseThrow());
            case "/login" -> writer.print(print(authenticator.login(email, password, Boolean.parseBoolean(request.getParameter("rememberMe")))));
            case "/link" -> writer.print(print(authenticator.loginByMagicLink(token)));
            case "/verify" -> writer.print(authenticator.verifyEmail(token));
            case "/reset" -> writer.print(authenticator.resetPassword(token, password));
            case "/code" -> writer.print(authenticator.loginByCode(code).name() + (authenticator.isRateLimited() ? " LIMITED" : ""));
            case "/pending" -> writer.print(authenticator.isMfaPending() ? PENDING : authenticator.isMfaSetupPending() ? SETUP_PENDING : NONE);
            case "/setup" -> writer.print(authenticator.getTotpSetup().map(setup -> setup.getUri().toString()).orElse(NONE));
            case "/latesetup" -> {
                response.flushBuffer();
                writer.print(authenticator.getTotpSetup().orElseThrow().getUri());
            }
            case "/setupavailable" -> writer.print(authenticator.isMfaSetupAvailable());
            case "/enable" -> writer.print(print(authenticator.enableMfa(password, code)));
            case "/disable" -> writer.print(authenticator.disableMfa(code));
            case "/recoverycodes" -> writer.print(print(authenticator.replaceRecoveryCodes(code)));
            case "/changepassword" -> writer.print(authenticator.changePassword(password, request.getParameter("newPassword")));
            case "/authenticate" -> {
                if (request.authenticate(response)) {
                    writer.print(request.getRemoteUser());
                }
            }
            case "/logout" -> authenticator.logout();
            default -> throw new IllegalArgumentException(request.getServletPath());
        }

        MessagePrinter.print(request, response, authenticator);
    }

    private String print(AuthenticationStatus status) {
        return status.name() + (authenticator.isMfaSetupRefused() ? SETUP_REFUSED : "");
    }

    private String hash(String password) {
        return password == null ? null : OUTDATED.equals(password) ? outdatedHash(password) : passwords.hash(password);
    }

    /**
     * Returns a hash with fewer iterations than configured, which a login replaces.
     */
    private static String outdatedHash(String password) {
        try {
            var keySpec = new PBEKeySpec(password.toCharArray(), SALT, OUTDATED_ITERATIONS, HASH_BITS);
            var hash = SecretKeyFactory.getInstance(ALGORITHM).generateSecret(keySpec).getEncoded();
            var encoder = Base64.getEncoder();
            return String.join(":", ALGORITHM, String.valueOf(OUTDATED_ITERATIONS), encoder.encodeToString(SALT), encoder.encodeToString(hash));
        }
        catch (GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String print(List<String> recoveryCodes) {
        return String.join(",", recoveryCodes);
    }

}
