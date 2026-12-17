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
package org.omnifaces.security;

import java.io.IOException;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.RequestScoped;
import jakarta.faces.application.FacesMessage;
import jakarta.faces.context.FacesContext;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.ServletContext;

import org.omnifaces.security.internal.RateLimits;
import org.omnifaces.security.internal.SecuritySettings;
import org.omnifaces.security.internal.UnverifiedLogin;

/**
 * The {@code security} bean, for Faces pages, e.g.:
 *
 * <pre>
 * &lt;h:commandButton value="Login" action="#{security.login(loginForm.email, loginForm.password)}" /&gt;
 * &lt;h:commandButton value="Logout" action="#{security.logout}" /&gt;
 * Hello, #{security.user.email}
 * </pre>
 *
 * It delegates to {@link SecurityAuthenticator}. Without Faces, this bean does not exist.
 */
@Named("security")
@RequestScoped
public class SecurityFacade {

    @Inject
    private SecurityAuthenticator authenticator;

    private SecurityUser user;
    private final LinkUser emailVerificationUser = new LinkUser();
    private final LinkUser passwordResetUser = new LinkUser();
    private final LinkUser magicLinkUser = new LinkUser();

    /**
     * The user of the last token which was looked up, so that a page looks a token up once per request.
     */
    private static final class LinkUser {

        private String token;
        private SecurityUser user;

        SecurityUser find(String token, Function<String, Optional<SecurityUser>> finder) {
            if (!Objects.equals(token, this.token)) {
                this.token = token;
                user = finder.apply(token).orElse(null);
            }

            return user;
        }

    }

    /**
     * Creates the bean. CDI creates it: inject it rather than create it.
     */
    public SecurityFacade() {
    }

    @PostConstruct
    void init() {
        user = authenticator.getUser().orElse(null);
    }

    /**
     * Logs in by email and password. On success, it redirects to the page which needed login, else to the configured {@link SecurityConfig#landingPage()}. On
     * failure, it adds the configured {@link SecurityConfig#loginFailedMessage()} as a global error message, or the
     * {@link SecurityConfig#emailNotVerifiedMessage()} when only the email is not verified, see {@link SecurityConfig#emailVerificationRequired()}, or the
     * {@link SecurityConfig#tooManyAttemptsMessage()} when a rate limit refused it. When a mechanism of the application wrote the response already, it
     * completes the Faces response.
     *
     * @param email The email.
     * @param password The password as the user typed it.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}.
     */
    public void login(String email, String password, boolean rememberMe) throws IOException {
        if (!authenticator.loginAndRedirect(email, password, rememberMe)) {
            if (UnverifiedLogin.isMarked()) {
                addGlobalMessage(true, settings().getEmailNotVerifiedMessage());
            }
            else {
                addLoginFailedMessage();
            }
        }
    }

    /**
     * Logs in by email and password, without remember me: {@link #login(String, String, boolean)} with {@code false}.
     *
     * @param email The email.
     * @param password The password as the user typed it.
     * @throws IOException When the redirect fails.
     */
    public void login(String email, String password) throws IOException {
        login(email, password, false);
    }

    /**
     * Returns the user who was logged in when this bean was first used in this request.
     *
     * @return The logged-in user, or {@code null} when not logged in.
     */
    public SecurityUser getUser() {
        return user;
    }

    /**
     * Logs out, invalidates the session, and redirects to the configured {@link SecurityConfig#logoutPage()}.
     *
     * @throws IOException When the redirect fails.
     */
    public void logout() throws IOException {
        authenticator.logoutAndRedirect();
    }

    /**
     * Changes the password of the logged-in user, see {@link SecurityAuthenticator#changePassword(String, String)}, and adds the configured
     * {@link SecurityConfig#passwordChangedMessage()} as a global info message, or the {@link SecurityConfig#passwordChangeFailedMessage()} as a global error
     * message when the current password does not match, or the {@link SecurityConfig#tooManyAttemptsMessage()} when a rate limit refused it.
     *
     * @param currentPassword The current password as the user typed it.
     * @param newPassword The new password as the user typed it; let the form require it and check its strength, e.g. by {@link SecurePassword}.
     * @throws IllegalArgumentException When the new password is {@code null} or empty.
     * @throws IllegalStateException When no user is logged in.
     */
    public void changePassword(String currentPassword, String newPassword) {
        if (authenticator.changePassword(currentPassword, newPassword)) {
            addGlobalMessage(false, settings().getPasswordChangedMessage());
        }
        else {
            addFailureMessage(settings().getPasswordChangeFailedMessage());
        }
    }

    /**
     * Sends an email verification link to the user with the given email, see {@link SecurityAuthenticator#sendEmailVerification(String)}, and adds the
     * configured {@link SecurityConfig#emailVerificationSentMessage()} as a global info message, whether the email is registered and not verified yet or not,
     * or the {@link SecurityConfig#tooManyAttemptsMessage()} as a global error message when a rate limit refused it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     */
    public void sendEmailVerification(String email) {
        addSentMessage(authenticator.sendEmailVerification(email), settings().getEmailVerificationSentMessage());
    }

    /**
     * Returns the user whose email the given email verification token verifies, when it is valid, without using it up, see
     * {@link SecurityAuthenticator#getEmailVerificationUser(String)}. It looks the token up once per request.
     *
     * @param token The token of the email verification link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailVerificationPage()}.
     * @return The user whose email the given token verifies, or {@code null} when the token is unknown, used or expired.
     */
    public SecurityUser getEmailVerificationUser(String token) {
        return emailVerificationUser.find(token, authenticator::getEmailVerificationUser);
    }

    /**
     * Verifies the email by the token of an email verification link, see {@link SecurityAuthenticator#verifyEmail(String)}. By default, it neither logs in nor
     * logs out; with {@link SecurityConfig#emailVerificationAutoLogin()}, which is discouraged, it also logs in. On success, it adds the configured
     * {@link SecurityConfig#emailVerifiedMessage()} as a global info message, keeps it in the flash, and redirects to the {@link SecurityConfig#loginPage()},
     * or as {@link #login(String, String)} does when logged in. When a rate limit refused it, it adds the {@link SecurityConfig#tooManyAttemptsMessage()} as a
     * global error message. On another failure, it does nothing more: the page tells by {@link #getEmailVerificationUser(String)} that the link is used or
     * expired.
     *
     * @param token The token of the email verification link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailVerificationPage()}.
     * @throws IOException When the redirect fails.
     */
    public void verifyEmail(String token) throws IOException {
        if (authenticator.verifyEmail(token)) {
            redirectAfterLink(settings().getEmailVerifiedMessage());
        }
        else {
            addTooManyAttemptsMessageIfMarked();
        }
    }

    /**
     * Sends a password reset link to the user with the given email, see {@link SecurityAuthenticator#sendPasswordReset(String)}, and adds the configured
     * {@link SecurityConfig#passwordResetSentMessage()} as a global info message, whether the email is registered or not, or the
     * {@link SecurityConfig#tooManyAttemptsMessage()} as a global error message when a rate limit refused it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     */
    public void sendPasswordReset(String email) {
        addSentMessage(authenticator.sendPasswordReset(email), settings().getPasswordResetSentMessage());
    }

    /**
     * Returns the user whose password the given password reset token resets, when it is valid, without using it up, see
     * {@link SecurityAuthenticator#getPasswordResetUser(String)}. It looks the token up once per request.
     *
     * @param token The token of the password reset link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#passwordResetPage()}.
     * @return The user whose password the given token resets, or {@code null} when the token is unknown, used or expired.
     */
    public SecurityUser getPasswordResetUser(String token) {
        return passwordResetUser.find(token, authenticator::getPasswordResetUser);
    }

    /**
     * Sets the new password by the token of a password reset link, see {@link SecurityAuthenticator#resetPassword(String, String)}. By default, it does not log
     * in, and logs out a caller who is logged in as the user; with {@link SecurityConfig#passwordResetAutoLogin()}, which is discouraged, it logs in. On
     * success, it adds the configured {@link SecurityConfig#passwordResetMessage()} as a global info message, keeps it in the flash, and redirects to the
     * {@link SecurityConfig#loginPage()}, or as {@link #login(String, String)} does when logged in. When a rate limit refused it, it adds the
     * {@link SecurityConfig#tooManyAttemptsMessage()} as a global error message. On another failure, it does nothing more: the page tells by
     * {@link #getPasswordResetUser(String)} that the link is used or expired.
     *
     * @param token The token of the password reset link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#passwordResetPage()}.
     * @param newPassword The new password as the user typed it; let the form require it and check its strength, e.g. by {@link SecurePassword}.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When the password is {@code null} or empty.
     */
    public void resetPassword(String token, String newPassword) throws IOException {
        if (authenticator.resetPassword(token, newPassword)) {
            redirectAfterLink(settings().getPasswordResetMessage());
        }
        else {
            addTooManyAttemptsMessageIfMarked();
        }
    }

    /**
     * Sends a magic link to the user with the given email, see {@link SecurityAuthenticator#sendMagicLink(String)}, and adds the configured
     * {@link SecurityConfig#magicLinkSentMessage()} as a global info message, whether the email is registered or not, or the
     * {@link SecurityConfig#tooManyAttemptsMessage()} as a global error message when a rate limit refused it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     */
    public void sendMagicLink(String email) {
        addSentMessage(authenticator.sendMagicLink(email), settings().getMagicLinkSentMessage());
    }

    /**
     * Returns the user whom the given magic link token logs in, when it is valid, without using it up, see
     * {@link SecurityAuthenticator#getMagicLinkUser(String)}. It looks the token up once per request.
     *
     * @param token The token of the magic link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#magicLinkPage()}.
     * @return The user whom the given token logs in, or {@code null} when the token is unknown, used or expired.
     */
    public SecurityUser getMagicLinkUser(String token) {
        return magicLinkUser.find(token, authenticator::getMagicLinkUser);
    }

    /**
     * Logs in by the token of a magic link, see {@link SecurityAuthenticator#loginByMagicLinkAndRedirect(String)}. On success, it redirects as
     * {@link #login(String, String)} does. On failure, it adds the configured {@link SecurityConfig#loginFailedMessage()} as a global error message, or the
     * {@link SecurityConfig#tooManyAttemptsMessage()} when a rate limit refused it.
     *
     * @param token The token of the magic link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#magicLinkPage()}.
     * @throws IOException When the redirect fails.
     */
    public void loginByMagicLink(String token) throws IOException {
        if (!authenticator.loginByMagicLinkAndRedirect(token)) {
            addLoginFailedMessage();
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void redirectAfterLink(String message) throws IOException {
        addGlobalMessage(false, message);
        var externalContext = FacesContext.getCurrentInstance().getExternalContext();
        externalContext.getSession(true); // MyFaces stores the flash in the session after the redirect is committed, and the link may have logged out.
        var flash = externalContext.getFlash();
        flash.setKeepMessages(true);
        flash.setRedirect(true);
        SecurityAuthenticator.redirectAfterLink();
    }

    private static void addLoginFailedMessage() {
        addFailureMessage(settings().getLoginFailedMessage());
    }

    /**
     * Adds the given message as a global error message, or the {@link SecurityConfig#tooManyAttemptsMessage()} when a rate limit refused an attempt in the
     * current request.
     */
    private static void addFailureMessage(String message) {
        if (!addTooManyAttemptsMessageIfMarked()) {
            addGlobalMessage(true, message);
        }
    }

    /**
     * Adds the given message as a global info message when a link was sent, else the {@link SecurityConfig#tooManyAttemptsMessage()} as a global error message.
     */
    private static void addSentMessage(boolean sent, String message) {
        if (sent) {
            addGlobalMessage(false, message);
        }
        else {
            addTooManyAttemptsMessage();
        }
    }

    private static void addTooManyAttemptsMessage() {
        addGlobalMessage(true, settings().getTooManyAttemptsMessage());
    }

    /**
     * Adds the {@link SecurityConfig#tooManyAttemptsMessage()} as a global error message when a rate limit refused an attempt in the current request, and
     * returns whether it did.
     */
    private static boolean addTooManyAttemptsMessageIfMarked() {
        var marked = RateLimits.isMarked();

        if (marked) {
            addTooManyAttemptsMessage();
        }

        return marked;
    }

    private static void addGlobalMessage(boolean error, String text) {
        var severity = error ? FacesMessage.SEVERITY_ERROR : FacesMessage.SEVERITY_INFO;
        FacesContext.getCurrentInstance().addMessage(null, new FacesMessage(severity, text, null));
    }

    private static SecuritySettings settings() {
        return SecuritySettings.of((ServletContext) FacesContext.getCurrentInstance().getExternalContext().getContext());
    }

}
