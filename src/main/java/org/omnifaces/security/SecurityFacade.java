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
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;

import jakarta.enterprise.context.RequestScoped;
import jakarta.faces.application.FacesMessage;
import jakarta.faces.context.FacesContext;
import jakarta.inject.Inject;
import jakarta.inject.Named;

import org.omnifaces.security.internal.CurrentExchange;
import org.omnifaces.security.internal.Expression;
import org.omnifaces.security.internal.Logins;
import org.omnifaces.security.internal.ProviderOutcome;
import org.omnifaces.security.internal.SecuritySettings;

/**
 * The {@code security} bean, for Faces pages, e.g.:
 *
 * <pre>
 * &lt;h:commandButton value="Login" action="#{security.login(yourLoginBacking.email, yourLoginBacking.password)}"&gt;
 *     &lt;f:ajax execute="@form" render=":messages" /&gt;
 * &lt;/h:commandButton&gt;
 * &lt;h:commandButton value="Logout" action="#{security.logout}"&gt;
 *     &lt;f:ajax /&gt;
 * &lt;/h:commandButton&gt;
 * Hello, #{security.user.email}
 * </pre>
 *
 * It delegates to {@link SecurityAuthenticator}. This bean exists without Faces too, e.g. for {@code #{security.user}} in {@link SecurityConfig}. Outside a
 * Faces request, every action which shows its outcome as a Faces message throws {@link IllegalStateException} before it does anything: call
 * {@link SecurityAuthenticator} there.
 */
@Named("security")
@RequestScoped
public class SecurityFacade {

    private static final String FORGET_NOT_LOGGED_IN = "Forgetting remember me needs a logged-in user.";
    private static final String NO_FACES_REQUEST = "This action of the security bean shows a Faces message, so it needs a Faces request."
        + " Call SecurityAuthenticator elsewhere.";

    @Inject
    private SecurityAuthenticator authenticator;

    private Caller caller;
    private List<String> recoveryCodes = List.of();
    private final LinkLookup<SecurityUser> emailVerificationUser = new LinkLookup<>();
    private final LinkLookup<SecurityUser> passwordResetUser = new LinkLookup<>();
    private final LinkLookup<String> emailChangeUndo = new LinkLookup<>();
    private final LinkLookup<SecurityUser> magicLinkUser = new LinkLookup<>();

    /**
     * What the last token which was looked up is for, so that a page looks a token up once per request.
     */
    private static final class LinkLookup<T> {

        private String token;
        private T found;

        T find(String token, Function<String, Optional<T>> finder) {
            if (!Objects.equals(token, this.token)) {
                this.token = token;
                found = finder.apply(token).orElse(null);
            }

            return found;
        }

    }

    /**
     * What was looked up for the current caller, so that a page looks it up once per request.
     */
    private static final class Caller {

        private final String uniqueId;
        private final SecurityUser user;
        private final Map<String, Boolean> linkableProviders = new HashMap<>();
        private final LinkLookup<String> emailChange = new LinkLookup<>();
        private final LinkLookup<Boolean> accountDeletion = new LinkLookup<>();
        private List<String> linkedProviders;
        private Boolean emailChangeAllowed;
        private Boolean mfaSetupAvailable;
        private SecurityTotpSetup totpSetup;

        Caller(String uniqueId, SecurityUser user) {
            this.uniqueId = uniqueId;
            this.user = user;
        }

    }

    /**
     * Creates the bean. CDI creates it: inject it rather than create it.
     */
    public SecurityFacade() {
    }

    /**
     * Returns the current caller, looked up again when a login or logout changed it, or after {@link #forgetCaller()}.
     */
    private Caller caller() {
        var uniqueId = CurrentExchange.request().getRemoteUser();

        if (caller == null || !Objects.equals(uniqueId, caller.uniqueId)) {
            caller = new Caller(uniqueId, authenticator.getUser().orElse(null));
        }

        return caller;
    }

    /**
     * Forgets the current caller, so that what an action changes about its user, a login failure included, is looked up again.
     */
    private void forgetCaller() {
        caller = null;
    }

    /**
     * Logs in by email and password. On success, it redirects to the page which needed login, else to the configured {@link SecurityConfig#landingPage()}; but
     * first to the {@link SecurityConfig#providerLinkPage()} when {@link #getProviderLink()} has a login by a provider which waits to be linked. When the user
     * has MFA or must have it, it redirects to the {@link SecurityConfig#mfaPage()} for the second step. On failure, it adds the configured
     * {@link SecurityMessages#loginFailed()} as a global error message, or the {@link SecurityMessages#emailNotVerified()} when only the email is not verified,
     * see {@link SecurityConfig#emailVerificationRequired()}, or the {@link SecurityMessages#mfaSetupRefused()} when only the user may not set up MFA at login,
     * see {@link SecurityUser#isMfaSetupAllowedAtLogin()}, or the {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it. When a mechanism of
     * the application wrote the response already, it completes the Faces response.
     *
     * @param email The email.
     * @param password The password as the user typed it.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}.
     */
    public void login(String email, String password, boolean rememberMe) throws IOException {
        forgetCaller();

        authenticatorWithMessages().loginAndRedirect(email, password, rememberMe);
        showMessage();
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
     * Returns the logged-in user. It looks the user up once per request, and again after a login or logout changed the caller, or after an action of this bean,
     * so {@link SecurityConfig#landingPage()} can depend on it.
     *
     * @return The logged-in user, or {@code null} when not logged in.
     */
    public SecurityUser getUser() {
        return caller().user;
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
     * {@link SecurityMessages#passwordChanged()} as a global info message, or the {@link SecurityMessages#wrongPassword()} as a global error message when the
     * current password does not match, or the {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it.
     *
     * @param currentPassword The current password as the user typed it.
     * @param newPassword The new password as the user typed it; let the form require it and check its strength, e.g. by {@link SecurePassword}.
     * @throws IllegalArgumentException When the new password is {@code null} or empty.
     * @throws IllegalStateException When no user is logged in.
     */
    public void changePassword(String currentPassword, String newPassword) {
        authenticatorWithMessages().changePassword(currentPassword, newPassword);
        forgetCaller();
        showMessage();
    }

    /**
     * Forgets every login with remember me of the logged-in user, on all devices, the current one included, see
     * {@link SecurityAuthenticator#forgetRememberMe(SecurityUser)}. Each session which is logged in already stays logged in. It adds the configured
     * {@link SecurityMessages#rememberMeForgotten()} as a global info message.
     *
     * @throws IllegalStateException When no user is logged in, or when the application has no {@link SecurityTokenStore}.
     */
    public void forgetRememberMe() {
        authenticatorWithMessages().forgetRememberMe(authenticator.getUser().orElseThrow(() -> new IllegalStateException(FORGET_NOT_LOGGED_IN)));
        showMessage();
    }

    /**
     * Sends an email verification link to the user with the given email, see {@link SecurityAuthenticator#sendEmailVerification(String)}, and adds the
     * configured {@link SecurityMessages#emailVerificationSent()} as a global info message, whether the email is registered and not verified yet or not, or the
     * {@link SecurityMessages#tooManyAttempts()} as a global error message when a rate limit refused it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     */
    public void sendEmailVerification(String email) {
        authenticatorWithMessages().sendEmailVerification(email);
        showMessage();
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
     * {@link SecurityMessages#emailVerified()} as a global info message, keeps it in the flash, and redirects to the {@link SecurityConfig#loginPage()}, or as
     * {@link #login(String, String)} does when logged in, or when the login waits for its second step. When a rate limit refused it, it adds the
     * {@link SecurityMessages#tooManyAttempts()} as a global error message. On another failure, it does nothing more: the page tells by
     * {@link #getEmailVerificationUser(String)} that the link is used or expired.
     *
     * @param token The token of the email verification link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailVerificationPage()}.
     * @throws IOException When the redirect fails.
     */
    public void verifyEmail(String token) throws IOException {
        if (authenticatorWithMessages().verifyEmail(token)) {
            redirectAfterLink();
        }
        else {
            showMessage();
        }
    }

    /**
     * Sends a password reset link to the user with the given email, see {@link SecurityAuthenticator#sendPasswordReset(String)}, and adds the configured
     * {@link SecurityMessages#passwordResetSent()} as a global info message, whether the email is registered or not, or the
     * {@link SecurityMessages#tooManyAttempts()} as a global error message when a rate limit refused it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     */
    public void sendPasswordReset(String email) {
        authenticatorWithMessages().sendPasswordReset(email);
        showMessage();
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
     * success, it adds the configured {@link SecurityMessages#passwordReset()} as a global info message, keeps it in the flash, and redirects to the
     * {@link SecurityConfig#loginPage()}, or as {@link #login(String, String)} does when logged in, or when the login waits for its second step. When a rate
     * limit refused it, it adds the {@link SecurityMessages#tooManyAttempts()} as a global error message. On another failure, it does nothing more: the page
     * tells by {@link #getPasswordResetUser(String)} that the link is used or expired.
     *
     * @param token The token of the password reset link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#passwordResetPage()}.
     * @param newPassword The new password as the user typed it; let the form require it and check its strength, e.g. by {@link SecurePassword}.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When the password is {@code null} or empty.
     */
    public void resetPassword(String token, String newPassword) throws IOException {
        if (authenticatorWithMessages().resetPassword(token, newPassword)) {
            redirectAfterLink();
        }
        else {
            showMessage();
        }
    }

    /**
     * Mails a link which changes the email of the logged-in user to the given new one, see {@link SecurityAuthenticator#sendEmailChange(String, String)}, and
     * adds the configured {@link SecurityMessages#emailChangeSent()} as a global info message, whether another user has the new email or not, or the
     * {@link SecurityMessages#wrongPassword()} as a global error message when the current password does not match or the user has none, or the
     * {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it. It adds the {@link SecurityMessages#emailChangeTooSoon()} when the last email
     * change of the user is too recent, and the {@link SecurityMessages#mfaFailed()} when the user has MFA on: use
     * {@link #sendEmailChange(String, String, String)} for such a user. Let a user without a password set one by {@link #sendPasswordReset(String)} first.
     *
     * @param currentPassword The current password as the user typed it.
     * @param newEmail The new email, in any case and with any surrounding whitespace; let the form require it and check it, e.g. by {@code @Email}.
     * @throws IllegalArgumentException When the new email is {@code null} or not well-formed.
     * @throws IllegalStateException As {@link SecurityAuthenticator#sendEmailChange(String, String)} throws it.
     */
    public void sendEmailChange(String currentPassword, String newEmail) {
        sendEmailChange(currentPassword, newEmail, null);
    }

    /**
     * Does what {@link #sendEmailChange(String, String)} does, with a code for a user who has MFA on, see
     * {@link SecurityAuthenticator#sendEmailChange(String, String, String)}.
     *
     * @param currentPassword The current password as the user typed it.
     * @param newEmail The new email, in any case and with any surrounding whitespace; let the form require it and check it, e.g. by {@code @Email}.
     * @param code The code of the authenticator app, or a recovery code, as the user typed it; ignored for a user without MFA.
     * @throws IllegalArgumentException When the new email is {@code null} or not well-formed.
     * @throws IllegalStateException As {@link SecurityAuthenticator#sendEmailChange(String, String, String)} throws it.
     */
    public void sendEmailChange(String currentPassword, String newEmail, String code) {
        authenticatorWithMessages().sendEmailChange(currentPassword, newEmail, code);
        forgetCaller();
        showMessage();
    }

    /**
     * Returns whether the logged-in user can change the email now, e.g. to hide the form, see {@link SecurityAuthenticator#isEmailChangeAllowed()}. It looks it
     * up once per request.
     *
     * @return Whether the logged-in user can change the email now.
     */
    public boolean isEmailChangeAllowed() {
        var current = caller();

        if (current.emailChangeAllowed == null) {
            current.emailChangeAllowed = authenticator.isEmailChangeAllowed();
        }

        return current.emailChangeAllowed;
    }

    /**
     * Returns the new email of the given email change token, when it is valid and of the logged-in user, without using it up, see
     * {@link SecurityAuthenticator#getEmailChange(String)}. It looks the token up once per request.
     *
     * @param token The token of the email change link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailChangePage()}.
     * @return The new email, or {@code null} when the token is unknown, used or expired, or not of the logged-in user.
     */
    public String getEmailChange(String token) {
        return caller().emailChange.find(token, authenticator::getEmailChange);
    }

    /**
     * Changes the email of the logged-in user by the token of an email change link, see {@link SecurityAuthenticator#changeEmail(String)}. On success, it adds
     * the configured {@link SecurityMessages#emailChanged()} as a global info message, keeps it in the flash, and redirects as {@link #login(String, String)}
     * does. On failure, it adds the {@link SecurityMessages#emailChangeFailed()} as a global error message, or the {@link SecurityMessages#tooManyAttempts()}
     * when a rate limit refused it.
     *
     * @param token The token of the email change link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailChangePage()}.
     * @throws IOException When the redirect fails.
     */
    public void changeEmail(String token) throws IOException {
        if (authenticatorWithMessages().changeEmail(token)) {
            redirectAfterLink();
        }
        else {
            showMessage();
        }
    }

    /**
     * Returns the old email of the given token of a link which undoes an email change, when it is valid, without using it up, see
     * {@link SecurityAuthenticator#getEmailChangeUndo(String)}. It looks the token up once per request.
     *
     * @param token The token of the link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#emailChangeUndoPage()}.
     * @return The old email, or {@code null} when the token is unknown, used or expired.
     */
    public String getEmailChangeUndo(String token) {
        return emailChangeUndo.find(token, authenticator::getEmailChangeUndo);
    }

    /**
     * Undoes an email change and sets the new password, by the token of the link which was mailed to the old email, see
     * {@link SecurityAuthenticator#undoEmailChange(String, String)}. On success, it adds the configured {@link SecurityMessages#emailChangeUndone()} as a
     * global info message, keeps it in the flash, and redirects to the {@link SecurityConfig#loginPage()}. When a rate limit refused it, it adds the
     * {@link SecurityMessages#tooManyAttempts()} as a global error message. On another failure, it does nothing more: the page tells by
     * {@link #getEmailChangeUndo(String)} that the link is used or expired.
     *
     * @param token The token of the link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#emailChangeUndoPage()}.
     * @param newPassword The new password as the user typed it; let the form require it and check its strength, e.g. by {@link SecurePassword}.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When the password is {@code null} or empty.
     */
    public void undoEmailChange(String token, String newPassword) throws IOException {
        if (authenticatorWithMessages().undoEmailChange(token, newPassword)) {
            redirectAfterLink();
        }
        else {
            showMessage();
        }
    }

    /**
     * Sends a magic link to the user with the given email, see {@link SecurityAuthenticator#sendMagicLink(String)}, and adds the configured
     * {@link SecurityMessages#magicLinkSent()} as a global info message, whether the email is registered or not, or the
     * {@link SecurityMessages#tooManyAttempts()} as a global error message when a rate limit refused it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     */
    public void sendMagicLink(String email) {
        authenticatorWithMessages().sendMagicLink(email);
        showMessage();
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
     * {@link #login(String, String)} does. On failure, it adds the configured {@link SecurityMessages#loginFailed()} as a global error message, or the
     * {@link SecurityMessages#emailNotVerified()}, the {@link SecurityMessages#mfaSetupRefused()} or the {@link SecurityMessages#tooManyAttempts()} as
     * {@link #login(String, String)} does.
     *
     * @param token The token of the magic link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#magicLinkPage()}.
     * @throws IOException When the redirect fails.
     */
    public void loginByMagicLink(String token) throws IOException {
        forgetCaller();

        authenticatorWithMessages().loginByMagicLinkAndRedirect(token);
        showMessage();
    }

    /**
     * Logs in by the given provider, see {@link SecurityAuthenticator#loginByProvider(String, boolean)}. When the login fails after the user comes back from
     * the provider, the next Faces page, normally the {@link SecurityConfig#loginPage()}, shows why as a global message.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, or when an attribute of the provider is
     * invalid.
     */
    public void loginByProvider(String provider, boolean rememberMe) throws IOException {
        authenticator.loginByProvider(provider, rememberMe);
    }

    /**
     * Logs in by the given provider, without remember me: {@link #loginByProvider(String, boolean)} with {@code false}.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When an attribute of the provider is invalid.
     */
    public void loginByProvider(String provider) throws IOException {
        loginByProvider(provider, false);
    }

    /**
     * Returns the login by a provider which waits to be linked to the logged-in user, see {@link SecurityAuthenticator#getProviderLink()}.
     *
     * @return The login by a provider which waits to be linked, or {@code null} when there is none.
     */
    public SecurityProviderLink getProviderLink() {
        return authenticator.getProviderLink().orElse(null);
    }

    /**
     * Links the login of {@link #getProviderLink()} to the logged-in user, see {@link SecurityAuthenticator#confirmProviderLink()}, and redirects as
     * {@link #redirectAfterLogin()} does. The next Faces page shows the {@link SecurityMessages#providerLinked()} or the
     * {@link SecurityMessages#providerLinkFailed()} as a global message.
     *
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When no user is logged in.
     */
    public void confirmProviderLink() throws IOException {
        ProviderOutcome.save(authenticator.confirmProviderLink() ? SecurityProviderStatus.LINKED : SecurityProviderStatus.LINK_FAILED);
        forgetCaller();
        redirectAfterLogin();
    }

    /**
     * Forgets the login of {@link #getProviderLink()}, without linking it, and redirects as {@link #redirectAfterLogin()} does.
     *
     * @throws IOException When the redirect fails.
     */
    public void cancelProviderLink() throws IOException {
        authenticator.cancelProviderLink();
        redirectAfterLogin();
    }

    /**
     * Returns the providers by which the logged-in user can log in, see {@link SecurityAuthenticator#getLinkedProviders()}.
     *
     * @return The names of the providers, see {@link SecurityOAuthProvider#name()}.
     * @throws IllegalStateException When no user is logged in, or the application has no {@link SecurityExternalLoginStore}.
     */
    public List<String> getLinkedProviders() {
        var current = caller();

        if (current.linkedProviders == null) {
            current.linkedProviders = authenticator.getLinkedProviders();
        }

        return current.linkedProviders;
    }

    /**
     * Returns whether the logged-in user can link a login by the given provider, e.g. to hide the form, see
     * {@link SecurityAuthenticator#isProviderLinkable(String)}. It looks it up once per request and provider, and again after a provider is unlinked.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @return Whether the logged-in user can link a login by the given provider.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When the application has no {@link SecurityExternalLoginStore}.
     */
    public boolean isProviderLinkable(String provider) {
        return caller().linkableProviders.computeIfAbsent(provider, authenticator::isProviderLinkable);
    }

    /**
     * Links a login by the given provider to the logged-in user, see {@link SecurityAuthenticator#linkProvider(String, String)}. When the password is wrong, or
     * the user has none, it adds the configured {@link SecurityMessages#wrongPassword()} as a global error message, or the
     * {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it. After the user comes back from the provider, the page shows the
     * {@link SecurityMessages#providerLinked()} or the {@link SecurityMessages#providerLinkFailed()} as a global message.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param currentPassword The current password as the user typed it, not hashed.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When no user is logged in, or when an attribute of the provider is invalid.
     */
    public void linkProvider(String provider, String currentPassword) throws IOException {
        authenticatorWithMessages().linkProvider(provider, currentPassword);
        forgetCaller();
        showMessage();
    }

    /**
     * Unlinks all logins by the given provider from the logged-in user, see {@link SecurityAuthenticator#unlinkProvider(String)}, and adds the configured
     * {@link SecurityMessages#providerUnlinked()} as a global info message.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider, and none is linked to the user.
     * @throws IllegalStateException When no user is logged in, or the application has no {@link SecurityExternalLoginStore}.
     */
    public void unlinkProvider(String provider) {
        authenticatorWithMessages().unlinkProvider(provider);
        forgetCaller();
        showMessage();
    }

    /**
     * Returns whether a login waits for a code, see {@link SecurityAuthenticator#isMfaPending()}: the {@link SecurityConfig#mfaPage()} then asks for it.
     *
     * @return Whether a login waits for a code.
     */
    public boolean isMfaPending() {
        return authenticator.isMfaPending();
    }

    /**
     * Returns whether a login waits for the setup of MFA, see {@link SecurityAuthenticator#isMfaSetupPending()}: the {@link SecurityConfig#mfaPage()} then
     * offers it.
     *
     * @return Whether a login waits for the setup of MFA.
     */
    public boolean isMfaSetupPending() {
        return authenticator.isMfaSetupPending();
    }

    /**
     * Returns whether a login in the current request failed only because the email of its user is not verified, see
     * {@link SecurityAuthenticator#isEmailNotVerified()}. The login methods of this bean show the {@link SecurityMessages#emailNotVerified()} by themselves;
     * with {@link SecurityConfig#magicLinkAutoLogin()}, the {@link SecurityConfig#magicLinkPage()} must show a hint for it.
     *
     * @return Whether a login in the current request failed only because the email is not verified.
     */
    public boolean isEmailNotVerified() {
        return authenticator.isEmailNotVerified();
    }

    /**
     * Returns whether a login in the current request failed only because the user may not set up MFA at login, see
     * {@link SecurityAuthenticator#isMfaSetupRefused()}. {@link #login(String, String)} and {@link #loginByMagicLink(String)} show the
     * {@link SecurityMessages#mfaSetupRefused()} for it by themselves; with {@link SecurityConfig#magicLinkAutoLogin()}, the
     * {@link SecurityConfig#magicLinkPage()} must show a hint for it.
     *
     * @return Whether a login in the current request failed only because the user may not set up MFA at login.
     */
    public boolean isMfaSetupRefused() {
        return authenticator.isMfaSetupRefused();
    }

    /**
     * Returns whether the logged-in user has MFA.
     *
     * @return Whether the logged-in user has MFA.
     */
    public boolean isMfaEnabled() {
        var user = getUser();
        return user != null && user.getTotpSecret() != null;
    }

    /**
     * Returns whether the logged-in user can turn MFA on, e.g. to hide the form, see {@link SecurityAuthenticator#isMfaSetupAvailable()}. It looks it up once
     * per request, and again after MFA is turned on or off.
     *
     * @return Whether the logged-in user can turn MFA on.
     */
    public boolean isMfaSetupAvailable() {
        var current = caller();

        if (current.mfaSetupAvailable == null) {
            current.mfaSetupAvailable = authenticator.isMfaSetupAvailable();
        }

        return current.mfaSetupAvailable;
    }

    /**
     * Finishes a login by a code, see {@link SecurityAuthenticator#loginByCodeAndRedirect(String)}. On success, it redirects as {@link #login(String, String)}
     * does. On failure, it adds the configured {@link SecurityMessages#mfaFailed()} as a global error message, or the
     * {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it.
     *
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another
     * one than the secret was stored with.
     */
    public void loginByCode(String code) throws IOException {
        forgetCaller();

        authenticatorWithMessages().loginByCodeAndRedirect(code);
        showMessage();
    }

    /**
     * Returns what the user needs to add the application to an authenticator app, see {@link SecurityAuthenticator#getTotpSetup()}. It looks the user up once
     * per request. The response gets {@code Cache-Control: no-store}. Without {@link SecurityConfig#preventPrivatePageCaching()}, that is too late on a long
     * page, which is sent partly already: set that header before the page renders, e.g. by the {@code CacheControlFilter} of OmniFaces.
     *
     * @return The setup, or {@code null} when nobody can set up MFA in the current request, also because the user has it already.
     * @throws IllegalStateException When a user can set up MFA but the application has no {@link SecurityTokenStore}, or {@link SecurityConfig#totpSecretKey()}
     * is missing or invalid, when {@link SecurityConfig#totpIssuer()} is empty and a configured {@link SecurityConfig#baseURL()} is invalid, or when the
     * response is committed already without that header during development, see {@link SecurityConfig#baseURL()}; else, the latter logs a warning.
     */
    public SecurityTotpSetup getTotpSetup() {
        var current = caller();

        if (current.totpSetup == null && !isMfaEnabled()) {
            current.totpSetup = authenticator.getTotpSetup().orElse(null);
        }

        return current.totpSetup;
    }

    /**
     * Turns MFA on, see {@link SecurityAuthenticator#enableMfa(String, String)}. On success, {@link #getRecoveryCodes()} returns the recovery codes for the
     * rest of the request: let the page show them, and after a login which waited for the setup, go on by {@link #redirectAfterLogin()}. On failure, it adds
     * the configured {@link SecurityMessages#wrongPassword()} as a global error message when the password is wrong, or the
     * {@link SecurityMessages#mfaFailed()}, or the {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it.
     *
     * @param currentPassword The current password as the user typed it; ignored when the login waits for the setup.
     * @param code The code of the authenticator app, as the user typed it.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}, when {@link SecurityConfig#totpSecretKey()} is missing or invalid,
     * or when {@link SecurityUser#getTotpSecret()} does not return the stored secret.
     */
    public void enableMfa(String currentPassword, String code) {
        recoveryCodes = authenticatorWithMessages().enableMfa(currentPassword, code);
        forgetCaller();
        showMessage();
    }

    /**
     * Turns MFA on for a login which waits for the setup: {@link #enableMfa(String, String)} without password.
     *
     * @param code The code of the authenticator app, as the user typed it.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}, when {@link SecurityConfig#totpSecretKey()} is missing or invalid,
     * or when {@link SecurityUser#getTotpSecret()} does not return the stored secret.
     */
    public void enableMfa(String code) {
        enableMfa(null, code);
    }

    /**
     * Returns the recovery codes which {@link #enableMfa(String, String)} or {@link #replaceRecoveryCodes(String)} made in the current request. They cannot be
     * read again.
     *
     * @return The recovery codes; empty when none were made in the current request.
     */
    public List<String> getRecoveryCodes() {
        return recoveryCodes;
    }

    /**
     * Redirects to the page which needed login, else to the configured {@link SecurityConfig#landingPage()}, as {@link #login(String, String)} does, the
     * {@link SecurityConfig#providerLinkPage()} included: after a login which waited for the setup of MFA, once the user saw the recovery codes.
     *
     * @throws IOException When the redirect fails.
     */
    public void redirectAfterLogin() throws IOException {
        Logins.redirectToNext();
    }

    /**
     * Turns MFA off, see {@link SecurityAuthenticator#disableMfa(String)}, and adds the configured {@link SecurityMessages#mfaDisabled()} as a global info
     * message. On failure, it adds the {@link SecurityMessages#mfaFailed()} as a global error message, or the {@link SecurityMessages#tooManyAttempts()} when a
     * rate limit refused it.
     *
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @throws IllegalStateException When no user is logged in, or when a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is
     * missing, invalid or another one than the secret was stored with.
     */
    public void disableMfa(String code) {
        authenticatorWithMessages().disableMfa(code);
        forgetCaller();
        showMessage();
    }

    /**
     * Replaces the recovery codes, see {@link SecurityAuthenticator#replaceRecoveryCodes(String)}. On success, {@link #getRecoveryCodes()} returns the new ones
     * for the rest of the request. On failure, it adds a message as {@link #disableMfa(String)} does on failure.
     *
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @throws IllegalStateException When no user is logged in, when the application has no {@link SecurityTokenStore}, or when a code of an authenticator app
     * is given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another one than the secret was stored with.
     */
    public void replaceRecoveryCodes(String code) {
        recoveryCodes = authenticatorWithMessages().replaceRecoveryCodes(code);
        forgetCaller();
        showMessage();
    }

    /**
     * Mails a link which deletes the account of the logged-in user, see {@link SecurityAuthenticator#sendAccountDeletion(String)}, and adds the configured
     * {@link SecurityMessages#accountDeletionSent()} as a global info message, or the {@link SecurityMessages#wrongPassword()} as a global error message when
     * the current password does not match, or the {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it. It adds the
     * {@link SecurityMessages#emailChangeTooSoon()} when the last email change of the user is too recent, and the {@link SecurityMessages#mfaFailed()} when the
     * user has MFA on: use {@link #sendAccountDeletion(String, String)} for such a user.
     *
     * @param currentPassword The current password as the user typed it; ignored for a user who has none.
     * @throws IllegalStateException As {@link SecurityAuthenticator#sendAccountDeletion(String)} throws it.
     */
    public void sendAccountDeletion(String currentPassword) {
        sendAccountDeletion(currentPassword, null);
    }

    /**
     * Does what {@link #sendAccountDeletion(String)} does, with a code for a user who has MFA on, see
     * {@link SecurityAuthenticator#sendAccountDeletion(String, String)}.
     *
     * @param currentPassword The current password as the user typed it; ignored for a user who has none.
     * @param code The code of the authenticator app, or a recovery code, as the user typed it; ignored for a user without MFA.
     * @throws IllegalStateException As {@link SecurityAuthenticator#sendAccountDeletion(String, String)} throws it.
     */
    public void sendAccountDeletion(String currentPassword, String code) {
        authenticatorWithMessages().sendAccountDeletion(currentPassword, code);
        forgetCaller();
        showMessage();
    }

    /**
     * Returns whether the given account deletion token is valid and of the logged-in user, without using it up, see
     * {@link SecurityAuthenticator#isAccountDeletable(String)}. It looks the token up once per request.
     *
     * @param token The token of the account deletion link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#accountDeletionPage()}.
     * @return Whether {@link #deleteAccount(String)} can delete the account by the given token.
     */
    public boolean isAccountDeletable(String token) {
        return caller().accountDeletion.find(token, value -> authenticator.isAccountDeletable(value) ? Optional.of(true) : Optional.empty()) != null;
    }

    /**
     * Deletes the account of the logged-in user by the token of an account deletion link, see {@link SecurityAuthenticator#deleteAccount(String)}. On success,
     * it adds the configured {@link SecurityMessages#accountDeleted()} as a global info message, keeps it in the flash, and redirects to the configured
     * {@link SecurityConfig#logoutPage()}, evaluated before the deletion. On failure, it adds the {@link SecurityMessages#accountDeletionFailed()} as a global
     * error message, or the {@link SecurityMessages#tooManyAttempts()} when a rate limit refused it.
     *
     * @param token The token of the account deletion link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#accountDeletionPage()}.
     * @throws IOException When the redirect fails.
     */
    public void deleteAccount(String token) throws IOException {
        var logoutURL = SecuritySettings.urlOf(CurrentExchange.request(), SecuritySettings::getLogoutPage);

        if (authenticatorWithMessages().deleteAccount(token)) {
            keepMessage();
            Logins.redirect(logoutURL);
        }
        else {
            showMessage();
        }
    }

    /**
     * Returns the authenticator for an action which shows its outcome as a Faces message, so that the action does nothing when it cannot show it.
     *
     * @throws IllegalStateException When the current request is no Faces request.
     */
    private SecurityAuthenticator authenticatorWithMessages() {
        if (!Expression.FACES_AVAILABLE || FacesContext.getCurrentInstance() == null) {
            throw new IllegalStateException(NO_FACES_REQUEST);
        }

        return authenticator;
    }

    /**
     * Shows {@link SecurityAuthenticator#getLastMessage()} as a global message, if any.
     */
    private void showMessage() {
        authenticator.getLastMessage().ifPresent(message -> {
            var severity = message.isError() ? FacesMessage.SEVERITY_ERROR : FacesMessage.SEVERITY_INFO;
            FacesContext.getCurrentInstance().addMessage(null, new FacesMessage(severity, message.getText(), null));
        });
    }

    private void redirectAfterLink() throws IOException {
        keepMessage();
        Logins.redirectAfterLink();
    }

    /**
     * Shows the message of an action by a link, which can have changed the caller, after the redirect which follows.
     */
    private void keepMessage() {
        forgetCaller();
        showMessage();
        var externalContext = FacesContext.getCurrentInstance().getExternalContext();
        externalContext.getSession(true); // MyFaces stores the flash in the session after the redirect is committed, and the link may have logged out.
        var flash = externalContext.getFlash();
        flash.setKeepMessages(true);
        flash.setRedirect(true);
    }

}
