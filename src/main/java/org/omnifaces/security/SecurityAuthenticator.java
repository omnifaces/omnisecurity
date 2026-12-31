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

import static java.util.Objects.requireNonNull;
import static java.util.logging.Level.WARNING;

import java.io.IOException;
import java.net.URI;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.UnsatisfiedResolutionException;
import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;

import org.omnifaces.security.internal.ActionMessage;
import org.omnifaces.security.internal.Caching;
import org.omnifaces.security.internal.CurrentExchange;
import org.omnifaces.security.internal.ExternalLogins;
import org.omnifaces.security.internal.LinkCredential;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.Logins;
import org.omnifaces.security.internal.Mfa;
import org.omnifaces.security.internal.PasswordChanger;
import org.omnifaces.security.internal.PasswordRules;
import org.omnifaces.security.internal.PendingLoginCredential;
import org.omnifaces.security.internal.ProviderLogins;
import org.omnifaces.security.internal.ProviderOutcome;
import org.omnifaces.security.internal.RateLimits;
import org.omnifaces.security.internal.Redirects;
import org.omnifaces.security.internal.RememberMeStore;
import org.omnifaces.security.internal.SavedRequest;
import org.omnifaces.security.internal.SecuritySettings;
import org.omnifaces.security.internal.SignUps;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.internal.TokenStores;
import org.omnifaces.security.internal.Transactions;
import org.omnifaces.security.internal.UnverifiedLogin;
import org.omnifaces.security.internal.UserStores;

/**
 * Logs callers in and out, on servlet level. Usable from a filter, a servlet, a Jakarta REST resource, a Faces action, and code which they call on their
 * thread: it finds the current request and response itself. A servlet and what it calls get them as the declared filters of the request wrapped them, those of
 * {@code web.xml}, {@code web-fragment.xml} and {@code @WebFilter}; a forward or include by a servlet keeps those. A filter gets them as they entered the
 * filter chain, not as filters before it wrapped them. Not usable from a request listener, an authentication mechanism which the container calls before the
 * filter chain, or another thread: there it throws {@link IllegalStateException}. {@link #signUp(String, String, SecurityUserCreator)},
 * {@link #sendMagicLink(String)}, {@link #getMagicLinkUser(String)}, the email verification and password reset methods, unless they log in,
 * {@link #forgetRememberMe(SecurityUser)} and {@link #revokeLogins(SecurityUser)} need no request. Faces pages use the {@code security} bean instead, see
 * {@link SecurityFacade}.
 * <p>
 * Do not call within a transaction of the application a method which signs up, logs in, sends a link or changes a user: the stores must commit by themselves. A
 * method which only reads, such as {@link #getUser()}, is fine to be called within a transaction. Any of the former, except
 * {@link #forgetRememberMe(SecurityUser)}, throws {@link IllegalStateException} within a Jakarta transaction during development, see
 * {@link SecurityConfig#baseURL()}, and else logs a warning.
 */
@ApplicationScoped
public class SecurityAuthenticator {

    private static final Logger logger = Logger.getLogger(SecurityAuthenticator.class.getName());

    private static final String USER = "user";
    private static final String NOT_LOGGED_IN = "Changing the password needs a logged-in user.";
    private static final String EMAIL_NOT_LOGGED_IN = "Changing the email needs a logged-in user.";
    private static final String DELETION_NOT_LOGGED_IN = "Deleting the account needs a logged-in user.";
    private static final String LOGIN_AFTER_SETUP_FAILED = "The login after turning MFA on failed; the user can log in again.";
    private static final String LOGOUT_AFTER_DELETION_FAILED = "The logout after deleting the account failed; the account is deleted.";
    private static final String MFA_NOT_LOGGED_IN = "Turning MFA off and replacing recovery codes need a logged-in user.";
    private static final String LINK_NOT_LOGGED_IN = "Linking and unlinking a provider need a logged-in user.";

    @Inject
    private Logins logins;

    @Inject
    private UserStores userStores;

    @Inject
    private RememberMeStore rememberMeStore;

    @Inject
    private TokenStores tokenStores;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private SignUps signUps;

    @Inject
    private PasswordChanger passwordChanger;

    @Inject
    private RateLimits rateLimits;

    @Inject
    private ProviderLogins providerLogins;

    @Inject
    private ExternalLogins externalLogins;

    @Inject
    private Mfa mfa;

    /**
     * Creates the bean. CDI creates it: inject it rather than create it.
     */
    public SecurityAuthenticator() {
    }

    /**
     * Signs up a user: hashes the password, lets the given creator store the user, and sends an email verification link as
     * {@link #sendEmailVerification(String)} does. When the email is in use already, it does not call the creator, and sends a password reset link as
     * {@link #sendPasswordReset(String)} does, so that the owner of the email gets in by a new password. It does not log in.
     * {@link SecurityUserStore#isEmailInUse(String)} tells whether the email is in use; when {@link SecurityUserStore#findByEmail(String)} hides its user, e.g.
     * a blocked one, no mail is sent.
     *
     * <pre>
     * authenticator.signUp(
     *     yourForm.getEmail(), yourForm.getPassword(),
     *     (normalizedEmail, passwordHash) -&gt; yourUserService.create(normalizedEmail, passwordHash, yourForm.getName())
     * );
     * </pre>
     * <p>
     * Show the same response whenever it returns {@code true}: it does not tell whether the email is registered. It hashes the password also when the email is
     * in use, so that the time tells little: storing a new user still takes the time of the insert. Validate all fields of the form before calling this: the
     * creator is called only for an email which is not in use, so its exception tells that the email is not registered.
     * <p>
     * When the creator throws, it looks up the email again: when another request stored it meanwhile, the email is in use, else the exception propagates. Do
     * not call it within a transaction of the application: the user must be committed before the link is made, in another thread.
     * <p>
     * It checks only that the new password is not empty and has at most 1,024 {@code char}s: let the application check its strength, e.g. by
     * {@link SecurePassword} on its form, before calling this. It counts once for {@link SecurityConfig#clientRateLimit()} and
     * {@link SecurityConfig#linkRateLimit()}; when one refuses it, nothing is hashed, stored or sent.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @param creator Stores the user, by the normalized email and the password hash.
     * @return {@code false} when a rate limit refuses it; else {@code true}, also when the email is in use, the creator returns {@code false}, or mailing
     * fails.
     * @throws NullPointerException When the creator is {@code null}.
     * @throws IllegalArgumentException When the email is {@code null}, longer than 254 {@code char}s, has whitespace within, or has not one {@code @} between
     * other characters, or when the password is {@code null}, empty, or longer than 1,024 {@code char}s.
     * @throws IllegalStateException When {@link SecurityConfig#baseURL()} is not configured, an email verification or password reset setting is invalid, the
     * application has no {@link SecurityTokenStore} or not one {@link SecurityMailer}, the server offers no managed executor, or the current thread is no
     * thread of the application. The creator is not called then.
     * @throws UnsatisfiedResolutionException When the application has no {@link SecurityUserStore}.
     * @throws RuntimeException When the creator throws it, and the email is not in use afterwards.
     */
    public boolean signUp(String email, String password, SecurityUserCreator creator) {
        begin();
        var allowed = signUps.signUp(email, password, creator);

        if (!allowed) {
            ActionMessage.keepError(SecurityMessages::tooManyAttempts);
        }

        return allowed;
    }

    /**
     * Logs in by email and password. A caller who is logged in already is logged out first. On success, the session ID changes, so that an ID which leaked
     * before login is of no use. The page which needed login stays available to {@link #consumeContinueURL()}. It counts for
     * {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#loginRateLimit()}; when one refuses it, the password is not checked.
     * <p>
     * A user who has MFA, or must have it, is not logged in yet when the password matches: it returns {@link AuthenticationStatus#SEND_FAILURE}, and the login
     * waits in the session for its second step, for {@link SecurityConfig#mfaMaxAge()}. Check {@link #isMfaPending()} and {@link #isMfaSetupPending()} then.
     * When the user may not set up MFA at login, no login waits, and {@link #isMfaSetupRefused()} tells so. No login waits either when the user must set up MFA
     * while its email is not verified, see {@link #enableMfa(String, String)}. {@link #isEmailNotVerified()} tells whether the login failed because of the
     * email.
     * <p>
     * Do not call it within a transaction of the application: that may not see a password hash which the login replaces, and the session then ends on its next
     * request.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed: it is verified against {@link SecurityUser#getPasswordHash()}.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return {@link AuthenticationStatus#SUCCESS} when logged in; {@link AuthenticationStatus#SEND_FAILURE} when the credentials are invalid or no mechanism
     * logged the caller in, without telling whether the email or the password was wrong, when a rate limit refuses it or the password is blocked, see
     * {@link SecurityConfig#maxLoginFailures()}, and when the login waits for its second step; {@link AuthenticationStatus#SEND_CONTINUE} when a mechanism of
     * the application wrote the response already, also on a server whose {@code SecurityContext} reports that as a failure, which the caller must then leave
     * alone. Never {@link AuthenticationStatus#NOT_DONE}.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, or when the current thread handles no
     * request.
     */
    public AuthenticationStatus login(String email, String password, boolean rememberMe) {
        begin();

        if (rememberMe) {
            tokenStores.require();
        }

        return keepMessageOfLogin(
            email == null || password == null
                ? AuthenticationStatus.SEND_FAILURE
                : logins.login(new UsernamePasswordCredential(email, password), rememberMe)
        );
    }

    /**
     * Keeps the message of a login with the given status, which tells why it failed, and returns the status.
     */
    private AuthenticationStatus keepMessageOfLogin(AuthenticationStatus status) {
        if (isFailed(status)) {
            if (UnverifiedLogin.isMarked()) {
                ActionMessage.keepError(SecurityMessages::emailNotVerified);
            }
            else {
                ActionMessage.keepFailure(isMfaSetupRefused() ? SecurityMessages::mfaSetupRefused : SecurityMessages::loginFailed);
            }
        }

        return status;
    }

    /**
     * Returns whether a login with the given status failed in the current request, if any: it does not wait for its second step.
     */
    private boolean isFailed(AuthenticationStatus status) {
        return status == AuthenticationStatus.SEND_FAILURE && CurrentExchange.findRequest().filter(request -> !mfa.isStarted(request)).isPresent();
    }

    /**
     * Logs in by email and password, without remember me: {@link #login(String, String, boolean)} with {@code false}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @return The status, as {@link #login(String, String, boolean)} returns it.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public AuthenticationStatus login(String email, String password) {
        return login(email, password, false);
    }

    /**
     * Logs out, and invalidates the session. It also deletes the remember me token of the request: the one of its cookie, and the one of a login in the same
     * request, so neither logs in any more. When another request replaced the token of the cookie already, a thief may have the new one, so it then deletes all
     * remember me tokens of the user.
     *
     * @throws IllegalStateException When the current thread handles no request.
     */
    public void logout() {
        logins.logout();
    }

    /**
     * Returns the URL to continue to after login, and forgets it: the page which needed login, else the configured {@link SecurityConfig#landingPage()}. With
     * {@link SecurityConfig#oauthProviders()}, check {@link #getProviderLink()} first: a login by a provider may wait to be linked.
     *
     * @return The URL to continue to after login.
     * @throws IllegalStateException When the current thread handles no request, or when the landing page does not start with one slash.
     */
    public String consumeContinueURL() {
        return SavedRequest.consumeContinueURL(CurrentExchange.request());
    }

    /**
     * Logs in by email and password as {@link #login(String, String, boolean)} does, and on success redirects to {@link #consumeContinueURL()}, or to the
     * {@link SecurityConfig#providerLinkPage()} when {@link #getProviderLink()} has a login by a provider which waits to be linked. When the login waits for
     * its second step, it redirects to the {@link SecurityConfig#mfaPage()}. A Faces ajax request gets a partial redirect. Within a Faces request, Faces
     * redirects, and the Faces response is completed whenever the response is handled, so a Faces action can call it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return {@code true} when the response is handled: redirected after login or to its second step, or written by a mechanism of the application;
     * {@code false} when the login failed, with the response left alone, so the caller can show the login form again.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, or when the current thread handles no
     * request, or when the page to redirect to does not start with one slash; the user is logged in then, unless the login waits for its second step.
     */
    public boolean loginAndRedirect(String email, String password, boolean rememberMe) throws IOException {
        return logins.redirectAfter(login(email, password, rememberMe));
    }

    /**
     * Logs in by email and password, without remember me, and redirects: {@link #loginAndRedirect(String, String, boolean)} with {@code false}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @return Whether the response is handled, as {@link #loginAndRedirect(String, String, boolean)} returns it.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When the current thread handles no request, or when the page to redirect to does not start with one slash, as
     * {@link #loginAndRedirect(String, String, boolean)} throws it.
     */
    public boolean loginAndRedirect(String email, String password) throws IOException {
        return loginAndRedirect(email, password, false);
    }

    /**
     * Logs out as {@link #logout()} does, and redirects to the configured {@link SecurityConfig#logoutPage()}, evaluated before the logout. The user is logged
     * out also when evaluating it fails. A Faces ajax request gets a partial redirect. Within a Faces request, Faces redirects, so a Faces action can call it.
     *
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When the current thread handles no request, or when the logout page does not start with one slash; the user is logged out
     * then.
     */
    public void logoutAndRedirect() throws IOException {
        String logoutURL;

        try {
            logoutURL = SecuritySettings.urlOf(CurrentExchange.request(), SecuritySettings::getLogoutPage);
        }
        finally {
            logout();
        }

        Logins.redirect(logoutURL);
    }

    /**
     * Returns the logged-in user, by {@link SecurityUserStore#findByCallerUniqueId(String)}.
     *
     * @return The logged-in user, if any.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public Optional<SecurityUser> getUser() {
        var callerUniqueId = CurrentExchange.request().getRemoteUser();
        return callerUniqueId == null ? Optional.empty() : userStores.get().findByCallerUniqueId(callerUniqueId);
    }

    private SecurityUser requireUser(String message) {
        return getUser().orElseThrow(() -> new IllegalStateException(message));
    }

    /**
     * Changes the password of the logged-in user, when the given current password matches. It stores the hash of the new password by
     * {@link SecurityUserStore#replacePasswordHash(SecurityUser, String, String)}, forgets every login with remember me of the user, as
     * {@link #forgetRememberMe(SecurityUser)} does, the one of the current device included, because its cookie may be copied, and deletes the magic links, the
     * password reset link, the email change link and the account deletion link of the user, and an email verification link when the email is verified already.
     * The current session stays logged in, and gets a new session ID; with {@link SecurityConfig#refreshLoginOnUserChange()}, the other sessions of the user
     * are logged out on their next request.
     * <p>
     * It checks only that the new password is not empty and has at most 1,024 {@code char}s: let the application check its strength, e.g. by
     * {@link SecurePassword} on its form, before calling this. A user without a password gets {@code false}: let such a user set one by
     * {@link #sendPasswordReset(String)}. When a store throws, the exception propagates. The store must commit the new password hash by itself, so do not call
     * it within a transaction of the application: the other sessions and the remember me are handled before that transaction commits. It counts as a password
     * login for {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#loginRateLimit()}; when one refuses it, the current password is not checked.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @param currentPassword The current password as the user typed it, not hashed.
     * @param newPassword The new password as the user typed it, not hashed.
     * @return Whether the password is changed; {@code false} when a rate limit refuses it, the password is blocked, see
     * {@link SecurityConfig#maxLoginFailures()}, the current password does not match, another request changed the password at the same time, or the session was
     * logged out or got a new ID since the request started.
     * @throws IllegalArgumentException When the new password is {@code null}, empty, or longer than 1,024 {@code char}s.
     * @throws IllegalStateException When no user is logged in, or when the current thread handles no request.
     */
    public boolean changePassword(String currentPassword, String newPassword) {
        begin();
        PasswordRules.requireNew(newPassword);
        var user = requireUser(NOT_LOGGED_IN);
        return ActionMessage.keep(
            currentPassword != null && passwordChanger
                .change(
                    CurrentExchange.request(), user, currentPassword, newPassword, () -> tokenLinks.sendChangeNotice(user, SecurityLoginChange.PASSWORD_CHANGED)
                ),
            SecurityMessages::passwordChanged, SecurityMessages::wrongPassword
        );
    }

    /**
     * Forgets every login with remember me of the given user, on all devices: deletes all its remember me tokens, so that no cookie logs in again. A session
     * which is logged in already stays logged in until it is logged out or expires. Call it e.g. when the user asks to forget all devices;
     * {@link #changePassword(String, String)}, {@link #resetPassword(String, String)} and {@link #enableMfa(String, String)} do it by themselves.
     * <p>
     * Preferably call it outside a transaction of the application. Within one, it works, but the tokens are only deleted when that commits. When it rolls back,
     * they stay, while {@link #getLastMessage()} still returns the {@link SecurityMessages#rememberMeForgotten()}.
     *
     * @param user The user.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}.
     */
    public void forgetRememberMe(SecurityUser user) {
        requireNonNull(user, USER);
        ActionMessage.forget();
        rememberMeStore.forget(user);
        ActionMessage.keepSuccess(SecurityMessages::rememberMeForgotten);
    }

    /**
     * Deletes everything by which the given user can log in without password, on all devices: every login with remember me, as
     * {@link #forgetRememberMe(SecurityUser)} does, and every link which was mailed already, be it a magic link, a password reset link, an email change link,
     * an account deletion link or an email verification link. Only the link which undoes an email change stays, because a thief could else end it. A session
     * which is logged in already stays logged in, and a login by a provider stays linked. Call it after the application blocked the user, or changed its
     * password hash by itself, and committed that: a login which still comes in between is then revoked as well. Without a {@link SecurityTokenStore}, the
     * application has none of these, and it does nothing.
     * <p>
     * To block a user, let {@link SecurityUserStore} and {@link SecurityExternalLoginStore} no longer find it. With
     * {@link SecurityConfig#refreshLoginOnUserChange()}, its sessions are then logged out on their next request, as they are after a change of the password
     * hash.
     *
     * @param user The user.
     */
    public void revokeLogins(SecurityUser user) {
        requireNonNull(user, USER);
        Transactions.refuse();
        tokenStores.find().ifPresent(tokenStore -> PasswordChanger.forgetLogins(tokenStore, user, true));
    }

    /**
     * Uses the given token of a link of the given kind: logs in by it when {@link TokenLinks#logsIn(LinkKind)}, else only verifies it, and logs out a caller
     * whose password it reset. A caller who verifies its own email stays logged in as it is. It returns {@code true} also when the token is used without login,
     * see {@link #isUsed(LinkKind)}. A token which is not valid, or a use which {@link SecurityConfig#clientRateLimit()} refuses, leaves a login alone, unless
     * the same link is used up at the same time. When a mechanism of the application wrote the response, it completes the Faces response, and returns
     * {@code false}.
     */
    private boolean use(LinkKind kind, String token, String password) {
        if (!rateLimits.allowsLinkUse()) {
            return false;
        }

        if (
            !tokenLinks.logsIn(kind) || kind == LinkKind.EMAIL_VERIFICATION && tokenLinks.find(kind, token).filter(SecurityAuthenticator::isCaller).isPresent()
        ) {
            var user = tokenLinks.verify(kind, token, password);
            user.filter(found -> kind == LinkKind.PASSWORD_RESET && isCaller(found)).ifPresent(found -> logout());
            return user.isPresent();
        }

        if (!tokenLinks.canLogIn(kind, token)) {
            return false;
        }

        var status = logins.login(new LinkCredential(kind, token, password), false);

        if (status == AuthenticationStatus.SEND_CONTINUE) {
            Redirects.completeFacesResponse();
            return false;
        }

        return status == AuthenticationStatus.SUCCESS || isUsed(kind);
    }

    /**
     * Returns whether the login by a link of the given kind, which did not succeed in the current request, used the link nevertheless: the login waits for its
     * second step, its user may not set up MFA at login, or the password is reset but the setup of MFA needs a verified email.
     */
    private boolean isUsed(LinkKind kind) {
        var request = CurrentExchange.request();
        return mfa.isStarted(request) || mfa.isSetupRefused(request) || kind == LinkKind.PASSWORD_RESET && UnverifiedLogin.isMarked();
    }

    /**
     * Sends an email verification link to the user with the given email, by the {@link SecurityMailer} of the application, and stores its token by the
     * {@link SecurityTokenStore} of the application, in the background as {@link #sendMagicLink(String)} does. The link is the configured
     * {@link SecurityConfig#baseURL()}, {@link SecurityConfig#emailVerificationPage()} and the token as request parameter
     * {@link SecurityConfig#tokenParameter()}. It works once, within {@link SecurityConfig#emailVerificationMaxAge()}. For an unknown email, or one which is
     * verified already, it sends nothing. Show the same response in every case. Call it after the user is committed, e.g. after sign-up, and again after the
     * email changed and {@link SecurityUser#isEmailVerified()} returns {@code false} again. Each call mails the user and replaces the earlier link; it counts
     * for {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#linkRateLimit()}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @return {@code false} when a rate limit refuses it; else {@code true}, also when nothing is sent.
     * @throws IllegalStateException When {@link SecurityConfig#baseURL()} is not configured, an email verification setting is invalid, the application has not
     * one {@link SecurityMailer}, the server offers no managed executor, or the current thread is no thread of the application.
     */
    public boolean sendEmailVerification(String email) {
        return send(LinkKind.EMAIL_VERIFICATION, email, SecurityMessages::emailVerificationSent);
    }

    private boolean send(LinkKind kind, String email, Function<SecurityMessages, String> sentMessage) {
        begin();
        return ActionMessage.keep(tokenLinks.send(kind, email), sentMessage, SecurityMessages::tooManyAttempts);
    }

    /**
     * Returns the user whose email the given email verification token verifies, when it is valid, without using it up: e.g. for the
     * {@link SecurityConfig#emailVerificationPage()}, to show whose email the link verifies, or that it is used or expired.
     *
     * @param token The token of the email verification link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailVerificationPage()}.
     * @return The user whose email the given token verifies, if it is valid.
     */
    public Optional<SecurityUser> getEmailVerificationUser(String token) {
        return tokenLinks.find(LinkKind.EMAIL_VERIFICATION, token);
    }

    /**
     * Verifies the email of the user of the given email verification token, by {@link SecurityUserStore#markEmailVerified(SecurityUser)} unless it is verified
     * already, and deletes the token. When {@code markEmailVerified} throws, the link stays usable, and the exception propagates; with
     * {@link SecurityConfig#emailVerificationAutoLogin()}, it runs within the login, where the server decides whether the exception propagates, the login
     * fails, or the server answers with status 500.
     * <p>
     * By default, it neither logs in nor logs out: whoever signed up chose the password, so the link only proves that the user controls the email. With
     * {@link SecurityConfig#emailVerificationAutoLogin()}, it also logs in, as {@link #loginByMagicLink(String)} does, the second step included, unless the
     * user is logged in already; that setting explains why it is discouraged.
     *
     * @param token The token of the email verification link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailVerificationPage()}.
     * @return Whether the email is verified, and with {@link SecurityConfig#emailVerificationAutoLogin()} also logged in, or waiting for the second step, see
     * {@link #isMfaPending()} and {@link #isMfaSetupPending()}, or refused by {@link #isMfaSetupRefused()}; {@code false} when the token is unknown, used or
     * expired, or sent to an earlier email of the user, when {@link SecurityConfig#clientRateLimit()} refuses it, and when a mechanism of the application wrote
     * the response.
     * @throws IllegalStateException When {@link SecurityConfig#emailVerificationAutoLogin()} is invalid, or the current thread is no thread of the application;
     * with {@link SecurityConfig#emailVerificationAutoLogin()}, also when the current thread handles no request.
     */
    public boolean verifyEmail(String token) {
        begin();
        return ActionMessage.keepOfLink(use(LinkKind.EMAIL_VERIFICATION, token, null), SecurityMessages::emailVerified);
    }

    /**
     * Sends a password reset link to the user with the given email, by the {@link SecurityMailer} of the application, and stores its token by the
     * {@link SecurityTokenStore} of the application, in the background as {@link #sendMagicLink(String)} does. The link is the configured
     * {@link SecurityConfig#baseURL()}, {@link SecurityConfig#passwordResetPage()} and the token as request parameter {@link SecurityConfig#tokenParameter()}.
     * It works once, within {@link SecurityConfig#passwordResetMaxAge()}. It goes also to a user whose email is not verified: that is how such a user recovers.
     * For an unknown email, it sends nothing. Show the same response in every case. Each call mails the user and replaces the earlier link; it counts for
     * {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#linkRateLimit()}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @return {@code false} when a rate limit refuses it; else {@code true}, also when nothing is sent.
     * @throws IllegalStateException When {@link SecurityConfig#baseURL()} is not configured, a password reset setting is invalid, the application has not one
     * {@link SecurityMailer}, the server offers no managed executor, or the current thread is no thread of the application.
     */
    public boolean sendPasswordReset(String email) {
        return send(LinkKind.PASSWORD_RESET, email, SecurityMessages::passwordResetSent);
    }

    /**
     * Returns the user whose password the given password reset token resets, when it is valid, without using it up: e.g. for the
     * {@link SecurityConfig#passwordResetPage()}, to show whose password the link resets, or that it is used or expired.
     *
     * @param token The token of the password reset link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#passwordResetPage()}.
     * @return The user whose password the given token resets, if it is valid.
     */
    public Optional<SecurityUser> getPasswordResetUser(String token) {
        return tokenLinks.find(LinkKind.PASSWORD_RESET, token);
    }

    /**
     * Sets the given password as the new password of the user of the given password reset token, and deletes the token. It stores the hash of
     * {@link SecurityPasswords#hash(String)} by {@link SecurityUserStore#updatePasswordHash(SecurityUser, String)}, and verifies the email by
     * {@link SecurityUserStore#markEmailVerified(SecurityUser)}: the link proves that the user controls the email. It forgets every login with remember me of
     * the user, as {@link #forgetRememberMe(SecurityUser)} does, deletes all its links except the one which undoes an email change, and unlinks every login by
     * a provider, because whoever linked it need not be the one who controls the email. When a store throws, the link stays usable, and the exception
     * propagates; with {@link SecurityConfig#passwordResetAutoLogin()}, it runs within the login, where the server decides whether the exception propagates,
     * the login fails, or the server answers with status 500. With {@link SecurityConfig#refreshLoginOnUserChange()}, every session of the user is logged out
     * on its next request.
     * <p>
     * By default, it does not log in: the user logs in by the login form with the new password, as the OWASP Forgot Password Cheat Sheet advises. A caller who
     * is logged in as the user is logged out at once. With {@link SecurityConfig#passwordResetAutoLogin()}, it also logs in, as
     * {@link #loginByMagicLink(String)} does, the second step included; that setting explains why it is discouraged. MFA stays on.
     * <p>
     * It checks only that the password is not empty and has at most 1,024 {@code char}s: let the application check its strength, e.g. by {@link SecurePassword}
     * on its form, before calling this. The stores must commit by themselves, so do not call it within a transaction of the application: a login at the same
     * time could else outlive the reset.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @param token The token of the password reset link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#passwordResetPage()}.
     * @param newPassword The new password as the user typed it, not hashed.
     * @return Whether the password is reset, and with {@link SecurityConfig#passwordResetAutoLogin()} also logged in, or waiting for the second step, see
     * {@link #isMfaPending()} and {@link #isMfaSetupPending()}, or refused by {@link #isMfaSetupRefused()} or by {@link #isEmailNotVerified()}; {@code false}
     * when the token is unknown, used or expired, or sent to an earlier email of the user, when {@link SecurityConfig#clientRateLimit()} refuses it, and when a
     * mechanism of the application wrote the response.
     * @throws IllegalArgumentException When the password is {@code null}, empty, or longer than 1,024 {@code char}s.
     * @throws IllegalStateException When {@link SecurityConfig#passwordResetAutoLogin()} is invalid, or the current thread is no thread of the application;
     * with {@link SecurityConfig#passwordResetAutoLogin()}, also when the current thread handles no request.
     */
    public boolean resetPassword(String token, String newPassword) {
        begin();
        PasswordRules.requireNew(newPassword);
        return ActionMessage.keepOfLink(use(LinkKind.PASSWORD_RESET, token, newPassword), SecurityMessages::passwordReset);
    }

    /**
     * Mails a link to the given new email, by which the logged-in user changes its email to that one, when the given current password matches. The email
     * changes only once the link is used by {@link #changeEmail(String)}, so it is verified from the start, and until then the user logs in by the current one.
     * It mails by the {@link SecurityMailer} of the application, which must implement {@link SecurityMailer#sendEmailChange(SecurityUser, String, URI)} and
     * {@link SecurityMailer#sendEmailChangeNotice(SecurityUser, String, Optional)}, and stores the token by the {@link SecurityTokenStore} of the application,
     * in the background as {@link #sendMagicLink(String)} does. The link is the configured {@link SecurityConfig#baseURL()},
     * {@link SecurityConfig#emailChangePage()} and the token as request parameter {@link SecurityConfig#tokenParameter()}. It works once, within
     * {@link SecurityConfig#emailChangeMaxAge()}. The new email is stored with the token, not in the link, so
     * {@link SecurityTokenStore#persist(SecurityUser, String, SecurityTokenType, Instant, String)} and {@link SecurityToken#getEmail()} must be implemented.
     * <p>
     * When the new email is in use already, no mail goes out, and it returns {@code true} as well, so show the same response. A user without a password gets
     * {@code false}, because a stolen session would be enough to take over the account: let such a user set one by {@link #sendPasswordReset(String)} first. A
     * user who has MFA on gets {@code false} as well: use {@link #sendEmailChange(String, String, String)}. So does a user whose last email change is within
     * {@link SecurityConfig#emailChangeUndoGracePeriod()}, see {@link #isEmailChangeAllowed()}, unless the new email is the old one of that change.
     * <p>
     * The link no longer works after another call, after a password change or reset, and after {@link #revokeLogins(SecurityUser)}. An application whose
     * {@link SecurityUser#getCallerUniqueId()} returns the email cannot use this.
     * <p>
     * It counts as a password login for {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#loginRateLimit()}, and for
     * {@link SecurityConfig#linkRateLimit()} by the new email and, with a counter of its own, by the current one.
     *
     * @param currentPassword The current password as the user typed it, not hashed.
     * @param newEmail The new email, in any case and with any surrounding whitespace.
     * @return {@code false} when a rate limit refuses it, see {@link #isRateLimited()}, the current password does not match or is blocked, see
     * {@link SecurityConfig#maxLoginFailures()}, the user has none or has MFA on, or the last email change is too recent; else {@code true}, also when the new
     * email is in use or mailing fails.
     * @throws IllegalArgumentException When the new email is {@code null} or not well-formed.
     * @throws IllegalStateException When no user is logged in, when {@link SecurityConfig#emailChangePage()} or {@link SecurityConfig#emailChangeUndoPage()} is
     * not set while it must be, or as {@link #sendMagicLink(String)} throws it.
     */
    public boolean sendEmailChange(String currentPassword, String newEmail) {
        return sendEmailChange(currentPassword, newEmail, null);
    }

    /**
     * Does what {@link #sendEmailChange(String, String)} does, also for a user who has MFA on: when the given code is valid as well. So a thief who has the
     * session and the password cannot change the email of such a user. For a user without MFA, the code is ignored.
     * <p>
     * It checks the password first, then {@link #isEmailChangeAllowed()}, and then the code, which it uses up. The code counts for
     * {@link SecurityConfig#mfaRateLimit()}.
     *
     * @param currentPassword The current password as the user typed it, not hashed.
     * @param newEmail The new email, in any case and with any surrounding whitespace.
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @return What {@link #sendEmailChange(String, String)} returns; also {@code false} when the user has MFA on and the code is not valid.
     * @throws IllegalArgumentException When the new email is {@code null} or not well-formed.
     * @throws IllegalStateException As {@link #sendEmailChange(String, String)} throws it, and when a code of an authenticator app is given while
     * {@link SecurityConfig#totpSecretKey()} is missing, invalid or another one than the secret was stored with.
     */
    public boolean sendEmailChange(String currentPassword, String newEmail, String code) {
        begin();
        var normalizedEmail = RateLimits.requireEmail(newEmail);
        tokenLinks.requireSendable(LinkKind.EMAIL_CHANGE);
        var user = requireUser(EMAIL_NOT_LOGGED_IN);
        var request = CurrentExchange.request();
        var sent = passwordChanger.isConfirmed(request, user, currentPassword)
            && tokenLinks.allowsChange(request, user, normalizedEmail)
            && mfa.isConfirmed(request, user, code)
            && tokenLinks.sendChange(request, user, normalizedEmail);
        return keepSent(sent, SecurityMessages::emailChangeSent);
    }

    /**
     * Returns whether the logged-in user can change the email now: {@code false} without a password, and within
     * {@link SecurityConfig#emailChangeUndoGracePeriod()} after the last change. Use it to hide the form, or to tell this apart from a wrong password after
     * {@link #sendEmailChange(String, String)} returned {@code false}. A change back to the old email is allowed nevertheless.
     *
     * @return Whether the logged-in user can change the email now; {@code false} when nobody is logged in.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}, unless {@link SecurityConfig#emailChangeUndoGracePeriod()} is
     * {@code 0}.
     */
    public boolean isEmailChangeAllowed() {
        return getUser().filter(user -> user.getPasswordHash() != null).filter(tokenLinks::allowsChange).isPresent();
    }

    /**
     * Returns the new email of the given token of an email change link, when it is valid and of the logged-in user, without using it up, e.g. to show it on the
     * page of the link.
     *
     * @param token The token of the link.
     * @return The new email; empty when the token is unknown, used or expired, or not of the logged-in user, or when nobody is logged in.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public Optional<String> getEmailChange(String token) {
        return tokenLinks.findNewEmail(token, SecurityAuthenticator::isCaller);
    }

    /**
     * Changes the email of the logged-in user by the token of an email change link, by {@link SecurityUserStore#updateEmail(SecurityUser, String)}, and uses
     * the token up. The new email is verified by it. The user must be logged in as the one who asked for the link: whoever receives the mail after a typo in
     * the new email then cannot confirm it, and take over the account by a password reset. The user stays logged in, and keeps its password, MFA, remember me
     * and linked providers. Links which were mailed to the old email no longer work.
     * <p>
     * Before the email changes, it mails a notice to the old email by {@link SecurityMailer#sendEmailChangeNotice(SecurityUser, String, Optional)}. When that
     * fails, the exception propagates, and the email stays. The notice has a link which undoes the change by {@link #undoEmailChange(String, String)}, within
     * {@link SecurityConfig#emailChangeUndoGracePeriod()}, unless that is {@code 0}. A change back to the old email, or of an email which was not verified, has
     * no such link.
     * <p>
     * Do it only by a POST request, e.g. of a button on the page of the link: a mail scanner may open the link before the user does. It counts for
     * {@link SecurityConfig#clientRateLimit()}. When a store throws, the exception propagates, and the link stays usable. The store must commit the new email
     * by itself, so do not call it within a transaction of the application.
     *
     * @param token The token of the link.
     * @return Whether the email is changed; {@code false} when the token is unknown, used or expired, or not of the logged-in user, when nobody is logged in or
     * the session was logged out since the request started, when another user got the new email meanwhile, or when a rate limit refuses it, see
     * {@link #isRateLimited()}.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean changeEmail(String token) {
        begin();
        return ActionMessage.keep(
            rateLimits.allowsLinkUse()
                && tokenLinks.findNewEmail(token, user -> isCaller(user) && passwordChanger.isLoggedIn(CurrentExchange.request(), user)).isPresent()
                && tokenLinks.verify(LinkKind.EMAIL_CHANGE, token, null).isPresent(),
            SecurityMessages::emailChanged, SecurityMessages::emailChangeFailed
        );
    }

    /**
     * Returns the old email of the given token of a link which undoes an email change, when it is valid, without using it up, e.g. to show it on the page of
     * the link. The caller need not be logged in.
     *
     * @param token The token of the link.
     * @return The old email; empty when the token is unknown, used or expired, or the user has yet another email by now.
     */
    public Optional<String> getEmailChangeUndo(String token) {
        return tokenLinks.findOldEmail(token);
    }

    /**
     * Undoes an email change by the token of the link which was mailed to the old email, and uses the token up. It is how a user recovers an account whose
     * email somebody else changed, so it does what a password reset does: it stores the hash of the given new password, forgets every login with remember me
     * and every link of the user, and unlinks every login by a provider. Then it restores the old email, as verified. It does not log in, and logs out a caller
     * who is logged in as the user; with {@link SecurityConfig#refreshLoginOnUserChange()}, the other sessions of the user are logged out on their next
     * request. The user can change the email again at once. A notice goes to the email which the user had until now, by
     * {@link SecurityMailer#sendEmailChangeUndoNotice(SecurityUser, String)}, in the background.
     * <p>
     * MFA stays as it is, so that whoever controls the old mailbox does not get past it. When whoever changed the email turned it on, the administrator has to
     * turn it off, by {@link SecurityUserStore#deleteTotpSecret(SecurityUser)}.
     * <p>
     * Do it only by a POST request, e.g. of a button on the page of the link: a mail scanner may open the link before the user does. It checks the new password
     * as {@link #resetPassword(String, String)} does, and counts for {@link SecurityConfig#clientRateLimit()}. When a store throws, the exception propagates,
     * and the link stays usable. Do not call it within a transaction of the application.
     *
     * @param token The token of the link.
     * @param newPassword The new password as the user typed it, not hashed.
     * @return Whether the change is undone; {@code false} when the token is unknown, used or expired, when another user has the old email by now, or when a
     * rate limit refuses it, see {@link #isRateLimited()}.
     * @throws IllegalArgumentException When the new password is {@code null}, empty, or longer than 1,024 {@code char}s.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean undoEmailChange(String token, String newPassword) {
        begin();
        PasswordRules.requireNew(newPassword);
        var user = rateLimits.allowsLinkUse() ? tokenLinks.undoChange(token, newPassword) : Optional.<SecurityUser>empty();
        user.filter(SecurityAuthenticator::isCaller).ifPresent(found -> logout());
        return ActionMessage.keepOfLink(user.isPresent(), SecurityMessages::emailChangeUndone);
    }

    /**
     * Sends a magic link to the user with the given email, by the {@link SecurityMailer} of the application, and stores its token by the
     * {@link SecurityTokenStore} of the application. The link is the configured {@link SecurityConfig#baseURL()}, {@link SecurityConfig#magicLinkPage()} and
     * the token as request parameter {@link SecurityConfig#tokenParameter()}. It works once, within {@link SecurityConfig#magicLinkMaxAge()}, and logs in
     * without remember me. It returns at once: it creates and mails the link in the background, on the default {@code ManagedExecutorService}, so the response
     * time does not tell whether an email is registered. For an unknown email, or one which is not verified while
     * {@link SecurityConfig#emailVerificationRequired()}, it sends nothing. When creating or mailing fails, it logs a warning. Show the same response in every
     * case. A {@code #{...}} in the magic link settings and in {@link SecurityConfig#emailVerificationRequired()} is evaluated on the current thread. The
     * {@link SecurityUserStore}, {@link SecurityTokenStore} and {@link SecurityMailer} run in the background without request scope, and in a transaction of
     * their own: call this after the user is committed. Each call mails the user and replaces the earlier link; it counts for
     * {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#linkRateLimit()}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @return {@code false} when a rate limit refuses it; else {@code true}, also when nothing is sent.
     * @throws IllegalStateException When {@link SecurityConfig#baseURL()} is not configured, a magic link setting is invalid, the application has not one
     * {@link SecurityMailer}, the server offers no managed executor, or the current thread is no thread of the application.
     */
    public boolean sendMagicLink(String email) {
        return send(LinkKind.MAGIC_LINK, email, SecurityMessages::magicLinkSent);
    }

    /**
     * Returns the user whom the given magic link token logs in, when it is valid, without using it up: e.g. for the {@link SecurityConfig#magicLinkPage()}, to
     * show whom the link logs in, or that it is used or expired.
     *
     * @param token The token of the magic link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#magicLinkPage()}.
     * @return The user whom the given token logs in, if it is valid.
     */
    public Optional<SecurityUser> getMagicLinkUser(String token) {
        return tokenLinks.find(LinkKind.MAGIC_LINK, token);
    }

    /**
     * Logs in by the token of a magic link of {@link #sendMagicLink(String)}, and deletes the token, as {@link #login(String, String, boolean)} does without
     * remember me, the second step included. A token which is not valid, or a use which {@link SecurityConfig#clientRateLimit()} refuses, leaves a login alone,
     * unless the same link is used up at the same time.
     *
     * @param token The token of the magic link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#magicLinkPage()}.
     * @return The status, as {@link #login(String, String, boolean)} returns it; {@link AuthenticationStatus#SEND_FAILURE} when the token is unknown, used or
     * expired, or {@link SecurityConfig#clientRateLimit()} refuses it.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public AuthenticationStatus loginByMagicLink(String token) {
        begin();
        return keepMessageOfLogin(
            rateLimits.allowsLinkUse() && tokenLinks.canLogIn(LinkKind.MAGIC_LINK, token)
                ? logins.login(new LinkCredential(LinkKind.MAGIC_LINK, token, null), false)
                : AuthenticationStatus.SEND_FAILURE
        );
    }

    /**
     * Logs in by the token of a magic link as {@link #loginByMagicLink(String)} does, and redirects as {@link #loginAndRedirect(String, String, boolean)} does.
     *
     * @param token The token of the magic link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#magicLinkPage()}.
     * @return Whether the response is handled, as {@link #loginAndRedirect(String, String, boolean)} returns it.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean loginByMagicLinkAndRedirect(String token) throws IOException {
        return logins.redirectAfter(loginByMagicLink(token));
    }

    /**
     * Starts a login by the given provider, and returns the URI where the user logs in at the provider: go there, e.g. by a script after a call of a REST
     * endpoint. The provider then sends the browser back to its {@link SecurityConfig#oauthCallbackPath()}, within 10 minutes, and OmniSecurity handles that
     * request itself. It counts for {@link SecurityConfig#clientRateLimit()}. It finds the user by
     * {@link SecurityExternalLoginStore#findByExternalLogin(String, String)}, logs in, the second step included, and redirects as
     * {@link #loginAndRedirect(String, String, boolean)} does.
     * <p>
     * When the login is linked to no user and no user has its email, {@link SecurityExternalLoginStore#createUser(String, SecurityOAuthUser)} may create one.
     * When a user has its email, it is never linked by itself: whoever controls it at the provider need not be that user. When the provider verified the email,
     * the user then logs in another way in the same session, and confirms, see {@link #getProviderLink()}; else the user links the login by
     * {@link #linkProvider(String, String)}. When nobody is logged in, it redirects to the {@link SecurityConfig#loginPage()}, where
     * {@link #consumeProviderStatus()} tells why.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return The URI where the user logs in at the provider.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, when an attribute of the provider is
     * invalid, or when the current thread handles no request.
     */
    public URI createProviderLoginURI(String provider, boolean rememberMe) {
        if (rememberMe) {
            tokenStores.require();
        }

        return providerLogins.start(CurrentExchange.request(), provider, rememberMe);
    }

    /**
     * Logs in by the given provider: redirects to the URI of {@link #createProviderLoginURI(String, boolean)}. A Faces ajax request gets a partial redirect.
     * Within a Faces request, Faces redirects, so a Faces action can call it.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, when an attribute of the provider is
     * invalid, or when the current thread handles no request.
     */
    public void loginByProvider(String provider, boolean rememberMe) throws IOException {
        Logins.redirect(createProviderLoginURI(provider, rememberMe).toString());
    }

    /**
     * Logs in by the given provider, without remember me: {@link #loginByProvider(String, boolean)} with {@code false}.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When an attribute of the provider is invalid, or when the current thread handles no request.
     */
    public void loginByProvider(String provider) throws IOException {
        loginByProvider(provider, false);
    }

    /**
     * Returns how a login by a provider, or the linking of one, ended in the current session, and forgets it: e.g. for the {@link SecurityConfig#loginPage()}.
     * On a Faces page, OmniSecurity shows the message for it by itself.
     *
     * @return The status, if a login by a provider or the linking of one ended within the last minute; empty after a login which succeeded.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public Optional<SecurityProviderStatus> consumeProviderStatus() {
        var status = ProviderOutcome.consume(CurrentExchange.request());
        status.ifPresent(ActionMessage::keep);
        return status;
    }

    /**
     * Returns the login by a provider which waits to be linked to the logged-in user: the user has the email of it, which the provider verified, and logged in
     * in another way after it, in the same session, within 10 minutes. A login by a provider in a session of that user itself does not wait. The redirect after
     * login goes to the {@link SecurityConfig#providerLinkPage()} then. Show the provider and the email, because the login may be of somebody else who used the
     * same browser, and let the user confirm it by {@link #confirmProviderLink()}, or refuse it by {@link #cancelProviderLink()}.
     *
     * @return The login by a provider which waits to be linked, if any.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public Optional<SecurityProviderLink> getProviderLink() {
        return providerLogins.findLink(CurrentExchange.request());
    }

    /**
     * Links the login of {@link #getProviderLink()} to the logged-in user, so that it logs in from now on. Go on by {@link #consumeContinueURL()}.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @return Whether it is linked; {@code false} when no login waits, or it is linked to another user meanwhile.
     * @throws IllegalStateException When no user is logged in, or the current thread handles no request.
     */
    public boolean confirmProviderLink() {
        begin();
        var linked = providerLogins.confirmLink(CurrentExchange.request(), requireUser(LINK_NOT_LOGGED_IN));
        ActionMessage.keep(linked ? SecurityProviderStatus.LINKED : SecurityProviderStatus.LINK_FAILED);
        return linked;
    }

    /**
     * Forgets the login of {@link #getProviderLink()}, without linking it. Go on by {@link #consumeContinueURL()}.
     *
     * @throws IllegalStateException When the current thread handles no request.
     */
    public void cancelProviderLink() {
        providerLogins.cancelLink(CurrentExchange.request());
    }

    /**
     * Returns the providers by which the logged-in user can log in, e.g. for an account page.
     *
     * @return The names of the providers, see {@link SecurityOAuthProvider#name()}.
     * @throws IllegalStateException When no user is logged in, the application has no {@link SecurityExternalLoginStore}, or the current thread handles no
     * request.
     */
    public List<String> getLinkedProviders() {
        return externalLogins.findProviders(requireUser(LINK_NOT_LOGGED_IN));
    }

    /**
     * Returns whether the logged-in user can link a login by the given provider, e.g. to hide the form: the user has a password, and no login by that provider
     * yet. See {@link #createProviderLinkURI(String, String)}.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @return Whether the logged-in user can link a login by the given provider; {@code false} when nobody is logged in.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When the application has no {@link SecurityExternalLoginStore}, or the current thread handles no request.
     */
    public boolean isProviderLinkable(String provider) {
        externalLogins.requireProvider(provider);
        return getUser().filter(user -> user.getPasswordHash() != null && !externalLogins.findProviders(user).contains(provider)).isPresent();
    }

    /**
     * Starts the linking of a login by the given provider to the logged-in user, when the given current password matches, and returns the URI where the user
     * logs in at the provider, as {@link #createProviderLoginURI(String, boolean)} does. The login may have another email than the user. The provider sends the
     * browser back, and OmniSecurity redirects to the page of the current request, by its {@code Referer}, else to the {@link SecurityConfig#landingPage()};
     * {@link #consumeProviderStatus()} tells there how it ended. The password counts for the rate limits, as by {@link #changePassword(String, String)}. A user
     * without a password cannot link one, because a stolen session would be enough: let such a user set one by {@link #sendPasswordReset(String)} first, which
     * also unlinks every login by a provider.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param currentPassword The current password as the user typed it, not hashed, so that a stolen session cannot link a login of the thief.
     * @return The URI where the user logs in at the provider; empty when the password is wrong or blocked, see {@link SecurityConfig#maxLoginFailures()}, the
     * user has none, or a rate limit refuses it.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When no user is logged in, when an attribute of the provider is invalid, or when the current thread handles no request.
     */
    public Optional<URI> createProviderLinkURI(String provider, String currentPassword) {
        begin();
        var request = CurrentExchange.request();
        var uri = Optional.of(requireUser(LINK_NOT_LOGGED_IN))
            .filter(user -> passwordChanger.isConfirmed(request, user, currentPassword))
            .map(user -> providerLogins.startLink(request, user, provider));

        if (uri.isEmpty()) {
            ActionMessage.keepFailure(SecurityMessages::wrongPassword);
        }

        return uri;
    }

    /**
     * Links a login by the given provider to the logged-in user: redirects to the URI of {@link #createProviderLinkURI(String, String)}, as
     * {@link #loginByProvider(String, boolean)} does.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param currentPassword The current password as the user typed it, not hashed.
     * @return Whether it redirected; {@code false} when the password is wrong, the user has none, or a rate limit refuses it, with the response left alone.
     * @throws IOException When the redirect fails.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider.
     * @throws IllegalStateException When no user is logged in, when an attribute of the provider is invalid, or when the current thread handles no request.
     */
    public boolean linkProvider(String provider, String currentPassword) throws IOException {
        var uri = createProviderLinkURI(provider, currentPassword);

        if (uri.isPresent()) {
            Logins.redirect(uri.get().toString());
        }

        return uri.isPresent();
    }

    /**
     * Unlinks all logins by the given provider from the logged-in user: they no longer log in. It also forgets every login with remember me of the user, as
     * {@link #forgetRememberMe(SecurityUser)} does, except the one of the current device. A session which is logged in already stays logged in until it is
     * logged out or expires; to end those as well, change the password. A user without a password who has no provider left can still set a password by
     * {@link #sendPasswordReset(String)}, or log in by {@link #sendMagicLink(String)}, when the application offers it.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}. One which is linked to the user does not need to be configured anymore.
     * @throws IllegalArgumentException When {@link SecurityConfig#oauthProviders()} has no such provider, and none is linked to the user.
     * @throws IllegalStateException When no user is logged in, the application has no {@link SecurityExternalLoginStore}, or the current thread handles no
     * request.
     */
    public void unlinkProvider(String provider) {
        begin();
        var user = requireUser(LINK_NOT_LOGGED_IN);
        externalLogins.unlink(user, provider, () -> tokenLinks.sendChangeNotice(user, SecurityLoginChange.PROVIDER_UNLINKED));
        ActionMessage.keepSuccess(SecurityMessages::providerUnlinked);
    }

    /**
     * Logs in the given user, whom the application itself verified, e.g. by a passkey, as {@link #login(String, String, boolean)} does, but without second
     * step: the application vouches for the whole login.
     * <p>
     * It checks nothing about the caller: whoever makes the application call it with a user is logged in as that user, also when that user has MFA. So call it
     * only right after the application verified the caller, by a check which is as strong as the whole login must be, and with the user whom that check proved,
     * never with one whom a request parameter names.
     * <p>
     * It finds the user again by {@link SecurityUserStore#findByCallerUniqueId(String)}. When the user is gone, has another password hash than the given one,
     * or its email is not verified while {@link SecurityConfig#emailVerificationRequired()}, it leaves a login alone. So pass the user as found right before or
     * during the check: a password reset during the check then refuses the login. It counts for no rate limit: limit the attempts of the check itself.
     * <p>
     * A user who must have MFA by {@link SecurityUser#isMfaRequired()} but has none is logged in as well, and stays so for the session, but gets no remember
     * me, also when it is asked. For such a user, let {@link SecurityUser#isMfaSetupAllowedAtLogin()} return {@code false}: else whoever has its password can
     * set up an authenticator app at login.
     *
     * @param user The user whom the application verified.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return The status, as {@link #login(String, String, boolean)} returns it, but {@link AuthenticationStatus#SEND_FAILURE} only when the user is
     * {@code null} or gone, when its password changed since it was found, when its email is not verified while that is required, or when no mechanism logged it
     * in.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, or when the current thread handles no
     * request.
     */
    public AuthenticationStatus loginVerifiedUser(SecurityUser user, boolean rememberMe) {
        begin();

        if (rememberMe) {
            tokenStores.require();
        }

        return keepMessageOfLogin(user == null ? AuthenticationStatus.SEND_FAILURE : logins.loginVerifiedUser(user, rememberMe));
    }

    /**
     * Logs in the given user, whom the application itself verified, as {@link #loginVerifiedUser(SecurityUser, boolean)} does, with the same warning, and
     * redirects as {@link #loginAndRedirect(String, String, boolean)} does.
     *
     * @param user The user whom the application verified.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return Whether the response is handled, as {@link #loginAndRedirect(String, String, boolean)} returns it.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, or when the current thread handles no
     * request.
     */
    public boolean loginVerifiedUserAndRedirect(SecurityUser user, boolean rememberMe) throws IOException {
        return logins.redirectAfter(loginVerifiedUser(user, rememberMe));
    }

    /**
     * Returns whether a login waits for a code in the current session: its user has MFA, and the password, link or login by a provider was valid. Ask for a
     * code then, and call {@link #loginByCode(String)}; {@link #logout()} forgets the login. Nobody is logged in yet.
     *
     * @return Whether a login waits for a code in the current session.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean isMfaPending() {
        return mfa.isPending(CurrentExchange.request());
    }

    /**
     * Returns whether a login waits for the setup of MFA in the current session: its user has none, must have it by {@link SecurityUser#isMfaRequired()}, and
     * may set it up by {@link SecurityUser#isMfaSetupAllowedAtLogin()}, and the password, link or login by a provider was valid. Offer the setup then, see
     * {@link #getTotpSetup()}; {@link #logout()} forgets the login. Nobody is logged in yet.
     *
     * @return Whether a login waits for the setup of MFA in the current session.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean isMfaSetupPending() {
        return mfa.isSetupPending(CurrentExchange.request());
    }

    /**
     * Returns whether a login in the current request failed only because the email of its user is not verified: a login by password, because of
     * {@link SecurityConfig#emailVerificationRequired()}, or one by password or link of a user who must set up MFA, see {@link #enableMfa(String, String)}.
     * Tell the user then to open the link of {@link #sendEmailVerification(String)}. It is {@code true} only when the password or the link is valid, so it
     * tells nothing to another caller. After a login by a provider, {@link #consumeProviderStatus()} tells it. To know whether the email of the logged-in user
     * is verified, see {@link SecurityUser#isEmailVerified()}.
     *
     * @return Whether a login in the current request failed only because the email is not verified.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean isEmailNotVerified() {
        return UnverifiedLogin.isMarked();
    }

    /**
     * Returns whether a login by password, link or provider in the current request failed only because its user must have MFA by
     * {@link SecurityUser#isMfaRequired()}, has none, and may not set it up by {@link SecurityUser#isMfaSetupAllowedAtLogin()}. Tell the user then to log in by
     * the check of the application, e.g. by a passkey, see {@link #loginVerifiedUser(SecurityUser, boolean)}. It is {@code true} only when the password, link
     * or login by a provider was valid, so it tells nothing to a caller who does not know the password. After a login by a provider, the login page is another
     * request: there, {@link #consumeProviderStatus()} returns {@link SecurityProviderStatus#MFA_SETUP_REFUSED}.
     *
     * @return Whether a login in the current request failed only because its user may not set up MFA at login.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean isMfaSetupRefused() {
        return mfa.isSetupRefused(CurrentExchange.request());
    }

    /**
     * Finishes the login which waits for a code in the current session, see {@link #isMfaPending()}, as {@link #login(String, String, boolean)} does, with
     * remember me when that login asked for it. Each code works once. When the code is not valid, the login keeps waiting. When the password or the MFA of the
     * user changed since, it is forgotten, and so is a login by password when the password gets blocked, see {@link SecurityConfig#maxLoginFailures()}. It
     * counts for {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#mfaRateLimit()}.
     *
     * @param code The code of the authenticator app, or a recovery code, as the user typed it: in any case, and with any spaces and dashes.
     * @return The status, as {@link #login(String, String, boolean)} returns it; {@link AuthenticationStatus#SEND_FAILURE} when no login waits for a code, the
     * code is not valid, or a rate limit refuses it.
     * @throws IllegalStateException When a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another
     * one than the secret was stored with, or when the current thread handles no request.
     */
    public AuthenticationStatus loginByCode(String code) {
        begin();
        var status = mfa.verifyPending(CurrentExchange.request(), code).map(this::finish).orElse(AuthenticationStatus.SEND_FAILURE);

        if (isFailed(status)) {
            ActionMessage.keepFailure(SecurityMessages::mfaFailed);
        }

        return status;
    }

    private AuthenticationStatus finish(PendingLoginCredential credential) {
        return logins.login(credential, credential.rememberMe());
    }

    /**
     * Finishes a login by a code as {@link #loginByCode(String)} does, and redirects as {@link #loginAndRedirect(String, String, boolean)} does.
     *
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @return Whether the response is handled, as {@link #loginAndRedirect(String, String, boolean)} returns it.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another
     * one than the secret was stored with, or when the current thread handles no request.
     */
    public boolean loginByCodeAndRedirect(String code) throws IOException {
        return logins.redirectAfter(loginByCode(code));
    }

    /**
     * Returns whether the logged-in user can turn MFA on by {@link #enableMfa(String, String)}, e.g. to hide the form: the user has no MFA yet, a verified
     * email and a password. A user who must have MFA by {@link SecurityUser#isMfaRequired()}, and has none, is logged out on the next request when
     * {@link SecurityConfig#refreshLoginOnUserChange()} is on, so it is {@code false} then as well, unless {@link #loginVerifiedUser(SecurityUser, boolean)}
     * logged the user in. For a login which waits for the setup, see {@link #isMfaSetupPending()}.
     *
     * @return Whether the logged-in user can turn MFA on; {@code false} when nobody is logged in.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean isMfaSetupAvailable() {
        return getUser().filter(user -> mfa.isSetupAvailable(CurrentExchange.request(), user)).isPresent();
    }

    /**
     * Returns what the user needs to add the application to an authenticator app: the logged-in user, or the one whose login waits for the setup, see
     * {@link #isMfaSetupPending()}. Show its URI as QR code, drawn by the page or the application itself, and its secret as text. The session keeps the same
     * secret until {@link #enableMfa(String, String)} confirms it, or the password changes. The authenticator app shows the {@link SecurityConfig#totpIssuer()}
     * and the email of the user. The response gets {@code Cache-Control: no-store}: without {@link SecurityConfig#preventPrivatePageCaching()}, call it before
     * the response is written, or set that header earlier.
     *
     * @return The setup; empty when nobody can set up MFA in the current request, see {@link #isMfaSetupAvailable()} and {@link #isMfaSetupPending()}.
     * @throws IllegalStateException When a user can set up MFA but the application has no {@link SecurityTokenStore}, or {@link SecurityConfig#totpSecretKey()}
     * is missing or invalid, when {@link SecurityConfig#totpIssuer()} is empty and a configured {@link SecurityConfig#baseURL()} is invalid, when the current
     * thread handles no request, or when the response is committed already without that header during development, see {@link SecurityConfig#baseURL()}; else,
     * the latter logs a warning.
     */
    public Optional<SecurityTotpSetup> getTotpSetup() {
        var setup = mfa.getSetup(CurrentExchange.request(), getUser());

        if (setup.isPresent()) {
            forbidCaching();
        }

        return setup;
    }

    /**
     * Turns MFA on for the user of {@link #getTotpSetup()}, when the given code of the authenticator app matches: from now on, a login by password, magic link
     * or provider also needs a code. It stores the encrypted secret by {@link SecurityUserStore#createTotpSecret(SecurityUser, String, long)}, and the hashes
     * of ten recovery codes by the {@link SecurityTokenStore}. Show the recovery codes to the user: each stands in once for a code when the authenticator app
     * is gone, and they cannot be read again.
     * <p>
     * It needs a user whose email is verified, see {@link SecurityUser#isEmailVerified()}, also when {@link SecurityConfig#emailVerificationRequired()} is
     * {@code false}: else whoever signs up with the email of another person could lock out that person, as a password reset leaves MFA on.
     * <p>
     * A logged-in user without a password cannot turn it on, because a stolen session would be enough: let such a user set one by
     * {@link #sendPasswordReset(String)} first. Such a user can set MFA up in a login which waits for it, see {@link SecurityUser#isMfaRequired()}.
     * <p>
     * A logged-in user stays logged in, with a new session ID. It forgets every login with remember me of the user, the one of the current device included,
     * because its cookie may be copied from before MFA, and with {@link SecurityConfig#refreshLoginOnUserChange()}, the other sessions of the user are logged
     * out on their next request. A login which waits for the setup is finished, without redirect: go on by {@link #consumeContinueURL()}. When a store throws,
     * MFA stays off, and the exception propagates; when only finishing the login fails, MFA is on, it logs a warning, and the user logs in again. A store which
     * throws within that login may make the server answer with status 500 in place of the recovery codes; the user then gets new ones by
     * {@link #replaceRecoveryCodes(String)}. The response gets {@code Cache-Control: no-store}, as by {@link #getTotpSetup()}, which tells what happens when it
     * is committed already.
     * <p>
     * The stores must commit by themselves, so do not call it within a transaction of the application. It counts for {@link SecurityConfig#clientRateLimit()}
     * and {@link SecurityConfig#mfaRateLimit()}, and the password also for {@link SecurityConfig#loginRateLimit()}.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @param currentPassword The current password as the user typed it, not hashed, so that a stolen session cannot lock out the user. It is ignored when the
     * login waits for the setup.
     * @param code The code of the authenticator app, as the user typed it.
     * @return The recovery codes; empty when nobody can set up MFA in the current request, the password is wrong or blocked, see
     * {@link SecurityConfig#maxLoginFailures()}, the user has none, the code is not valid, a rate limit refuses it, or the password changed at the same time.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}, when {@link SecurityConfig#totpSecretKey()} is missing or invalid,
     * when {@link SecurityUser#getTotpSecret()} does not return the stored secret, or when the current thread handles no request.
     * @throws UnsupportedOperationException When the {@link SecurityUserStore} does not support MFA.
     */
    public List<String> enableMfa(String currentPassword, String code) {
        begin();
        forbidCaching();
        var enabled = mfa.enable(CurrentExchange.request(), getUser(), currentPassword, code);
        enabled.ifPresent(outcome -> tokenLinks.sendChangeNotice(outcome.user(), SecurityLoginChange.MFA_ENABLED));
        enabled.flatMap(Mfa.Enabled::login).ifPresent(this::finishAfterSetup);

        if (enabled.isEmpty()) {
            ActionMessage.keepFailure(Mfa.isWrongPassword() ? SecurityMessages::wrongPassword : SecurityMessages::mfaFailed);
        }

        return enabled.map(Mfa.Enabled::recoveryCodes).orElse(List.of());
    }

    /**
     * Finishes a login after the setup of MFA. A failure is only logged: the user must see the recovery codes, and can log in again.
     */
    private void finishAfterSetup(PendingLoginCredential credential) {
        try {
            if (finish(credential) == AuthenticationStatus.SEND_FAILURE) {
                logger.warning(LOGIN_AFTER_SETUP_FAILED);
            }
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            logger.log(WARNING, LOGIN_AFTER_SETUP_FAILED, e);
        }
    }

    /**
     * Turns MFA on for a login which waits for the setup: {@link #enableMfa(String, String)} without password.
     *
     * @param code The code of the authenticator app, as the user typed it.
     * @return The recovery codes, as {@link #enableMfa(String, String)} returns them.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}, when {@link SecurityConfig#totpSecretKey()} is missing or invalid,
     * when {@link SecurityUser#getTotpSecret()} does not return the stored secret, or when the current thread handles no request.
     * @throws UnsupportedOperationException When the {@link SecurityUserStore} does not support MFA.
     */
    public List<String> enableMfa(String code) {
        return enableMfa(null, code);
    }

    /**
     * Turns MFA off for the logged-in user, when the given code is valid: deletes the secret and the recovery codes. The current session stays logged in, with
     * a new session ID; with {@link SecurityConfig#refreshLoginOnUserChange()}, the other sessions of the user are logged out on their next request, and also
     * the current one when {@link SecurityUser#isMfaRequired()}. The next login then asks for a new setup, when
     * {@link SecurityUser#isMfaSetupAllowedAtLogin()}. A current login by {@link #loginVerifiedUser(SecurityUser, boolean)} stays. It is also how a user moves
     * to another phone: turn MFA off, and on again. It counts for {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#mfaRateLimit()}.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @return Whether MFA is turned off; {@code false} when it was not on, the code is not valid, a rate limit refuses it, the password is blocked, see
     * {@link SecurityConfig#maxLoginFailures()}, or the session was logged out or got a new ID since the request started.
     * @throws IllegalStateException When no user is logged in, when a code of an authenticator app is given while {@link SecurityConfig#totpSecretKey()} is
     * missing, invalid or another one than the secret was stored with, or when the current thread handles no request.
     */
    public boolean disableMfa(String code) {
        begin();
        var user = requireUser(MFA_NOT_LOGGED_IN);
        return ActionMessage.keep(
            mfa.disable(CurrentExchange.request(), user, code, () -> tokenLinks.sendChangeNotice(user, SecurityLoginChange.MFA_DISABLED)),
            SecurityMessages::mfaDisabled, SecurityMessages::mfaFailed
        );
    }

    /**
     * Replaces the recovery codes of the logged-in user by ten new ones, when the given code is valid: the old ones no longer work. It counts for
     * {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#mfaRateLimit()}. The response gets {@code Cache-Control: no-store}, as by
     * {@link #getTotpSetup()}, which tells what happens when it is committed already.
     * <p>
     * The user gets a notice, by {@link SecurityMailer#sendLoginChangeNotice(SecurityUser, SecurityLoginChange)}, in the background, when the application has a
     * {@link SecurityMailer}.
     *
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @return The new recovery codes; empty when MFA is not on, the code is not valid, a rate limit refuses it, the password is blocked, see
     * {@link SecurityConfig#maxLoginFailures()}, or the session was logged out or got a new ID since the request started.
     * @throws IllegalStateException When no user is logged in, when the application has no {@link SecurityTokenStore}, when a code of an authenticator app is
     * given while {@link SecurityConfig#totpSecretKey()} is missing, invalid or another one than the secret was stored with, or when the current thread handles
     * no request.
     */
    public List<String> replaceRecoveryCodes(String code) {
        begin();
        forbidCaching();
        var user = requireUser(MFA_NOT_LOGGED_IN);
        var recoveryCodes = mfa.replaceRecoveryCodes(CurrentExchange.request(), user, code);

        if (recoveryCodes.isEmpty()) {
            ActionMessage.keepFailure(SecurityMessages::mfaFailed);
        }
        else {
            tokenLinks.sendChangeNotice(user, SecurityLoginChange.RECOVERY_CODES_REPLACED);
        }

        return recoveryCodes;
    }

    /**
     * Returns whether a rate limit refused an attempt in the current request: a sign-up, a login, a password change, a code, the sending of a link, or the use
     * of a link, see {@link SecurityConfig#clientRateLimit()}, {@link SecurityConfig#loginRateLimit()}, {@link SecurityConfig#mfaRateLimit()} and
     * {@link SecurityConfig#linkRateLimit()}. It tells such a refusal apart from another failure, e.g. to answer a REST client with status 429. It tells
     * nothing about whether an email is registered: the limits count unknown emails as well, and a refusal by the limit per email of a found user looks like a
     * wrong password.
     *
     * @return Whether a rate limit refused an attempt in the current request.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean isRateLimited() {
        return RateLimits.isMarked();
    }

    /**
     * Returns the message which tells the user how the last action of this bean in the current request ended, e.g. to show it on the page of a servlet: the one
     * of {@link SecurityMessages} which the {@code security} bean shows for it on a Faces page. It tells no more than the user may know, e.g. not whether an
     * email is registered.
     * <p>
     * It is empty before the first action, and after one which needs no message: a login which succeeded or waits for its second step, a sign-up which
     * {@link #signUp(String, String, SecurityUserCreator)} accepted, new recovery codes, and an email verification, password reset or undo link which is used
     * or expired, as its page tells that by itself. A method which only reads, a logout, {@link #revokeLogins(SecurityUser)}, and the start or cancellation of
     * a login by a provider leave the message of an earlier action. {@link #consumeProviderStatus()} counts as an action when it returns a status. A login by
     * {@link SecurityConfig#magicLinkAutoLogin()} which failed leaves its message to the {@link SecurityConfig#magicLinkPage()}.
     * <p>
     * It does not survive a redirect: keep the text in the session when the next page must show it. The text is evaluated on each call. A {@code #{...}} which
     * names a resource bundle of {@code faces-config.xml} works only within a Faces request, so name a CDI bean elsewhere, else the default text returns.
     *
     * @return The message of the last action, if any.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public Optional<SecurityMessage> getLastMessage() {
        return ActionMessage.find();
    }

    /**
     * Mails a link which deletes the account of the logged-in user to that user, when the given current password matches. The account stays as it is until the
     * user opens the link while logged in, and confirms it by {@link #deleteAccount(String)}. So a thief who has the session and the password cannot delete it
     * without the mailbox.
     * <p>
     * It mails by {@link SecurityMailer#sendAccountDeletion(SecurityUser, URI)}, in the background as {@link #sendMagicLink(String)} does. The link is the
     * configured {@link SecurityConfig#baseURL()}, {@link SecurityConfig#accountDeletionPage()} and the token as request parameter
     * {@link SecurityConfig#tokenParameter()}. It works once, within {@link SecurityConfig#accountDeletionMaxAge()}. It no longer works after another call,
     * after a change of the email, after a password change or reset, and after {@link #revokeLogins(SecurityUser)}.
     * <p>
     * For a user without a password, e.g. one who logs in by a provider, the password is ignored: the link confirms enough. A user who has MFA on gets
     * {@code false}: use {@link #sendAccountDeletion(String, String)}. So does a user whose last email change is within
     * {@link SecurityConfig#emailChangeUndoGracePeriod()}, because the link would go to the mailbox of whoever changed it; without such a period, or when the
     * old email was not verified, nothing stops that.
     * <p>
     * It counts as a password login for {@link SecurityConfig#clientRateLimit()} and {@link SecurityConfig#loginRateLimit()}, and for
     * {@link SecurityConfig#linkRateLimit()}. A user without a password counts only for the first and the last.
     *
     * @param currentPassword The current password as the user typed it, not hashed; ignored for a user who has none.
     * @return {@code false} when a rate limit refuses it, see {@link #isRateLimited()}, the current password does not match or is blocked, see
     * {@link SecurityConfig#maxLoginFailures()}, the user has MFA on, or the last email change is too recent; else {@code true}, also when mailing fails.
     * @throws IllegalStateException When no user is logged in, when {@link SecurityConfig#accountDeletionPage()} is not set, or as
     * {@link #sendMagicLink(String)} throws it.
     */
    public boolean sendAccountDeletion(String currentPassword) {
        return sendAccountDeletion(currentPassword, null);
    }

    /**
     * Does what {@link #sendAccountDeletion(String)} does, also for a user who has MFA on: when the given code is valid as well. For a user without MFA, the
     * code is ignored.
     * <p>
     * It checks the password first, then the time of the last email change, and then the code, which it uses up. The code counts for
     * {@link SecurityConfig#mfaRateLimit()}.
     *
     * @param currentPassword The current password as the user typed it, not hashed; ignored for a user who has none.
     * @param code The code of the authenticator app, or a recovery code, as the user typed it.
     * @return What {@link #sendAccountDeletion(String)} returns; also {@code false} when the user has MFA on and the code is not valid.
     * @throws IllegalStateException As {@link #sendAccountDeletion(String)} throws it, and when a code of an authenticator app is given while
     * {@link SecurityConfig#totpSecretKey()} is missing, invalid or another one than the secret was stored with.
     */
    public boolean sendAccountDeletion(String currentPassword, String code) {
        begin();
        tokenLinks.requireSendable(LinkKind.ACCOUNT_DELETION);
        var user = requireUser(DELETION_NOT_LOGGED_IN);
        var request = CurrentExchange.request();
        var sent = passwordChanger.isConfirmedForMail(request, user, currentPassword)
            && tokenLinks.allowsDeletion(request, user)
            && mfa.isConfirmed(request, user, code)
            && tokenLinks.sendDeletion(request, user);
        return keepSent(sent, SecurityMessages::accountDeletionSent);
    }

    /**
     * Returns whether the given token of an account deletion link is valid and of the logged-in user, without using it up, e.g. to show the button on the page
     * of the link.
     *
     * @param token The token of the link.
     * @return Whether {@link #deleteAccount(String)} can delete the account by the given token; {@code false} when the token is unknown, used or expired, or
     * not of the logged-in user, or when nobody is logged in.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean isAccountDeletable(String token) {
        return tokenLinks.find(LinkKind.ACCOUNT_DELETION, token).filter(SecurityAuthenticator::isCaller).isPresent();
    }

    /**
     * Deletes the account of the logged-in user by the token of an account deletion link, by {@link SecurityUserStore#deleteUser(SecurityUser)}, uses the token
     * up, and logs out. Before the deletion, it forgets every login with remember me and every link of the user, as {@link #revokeLogins(SecurityUser)} does.
     * With {@link SecurityConfig#refreshLoginOnUserChange()}, the other sessions of the user are logged out on their next request. The link works only for the
     * logged-in user who asked for it, so whoever merely gets hold of the link cannot use it.
     * <p>
     * Do it only by a POST request, e.g. of a button on the page of the link: a mail scanner may open the link before the user does. It counts for
     * {@link SecurityConfig#clientRateLimit()}. When a store throws before or in the deletion, the exception propagates, the link stays usable, and the user
     * stays logged in; remember me and the other links may be gone by then. When the logout after it fails, that is only logged. The store must commit the
     * deletion by itself, so do not call it within a transaction of the application.
     *
     * @param token The token of the link.
     * @return Whether the account is deleted; {@code false} when the token is unknown, used or expired, or not of the logged-in user, when nobody is logged in
     * or the session was logged out since the request started, or when a rate limit refuses it, see {@link #isRateLimited()}.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean deleteAccount(String token) {
        begin();
        var kind = LinkKind.ACCOUNT_DELETION;
        var deleted = rateLimits.allowsLinkUse()
            && tokenLinks.find(kind, token).filter(user -> isCaller(user) && passwordChanger.isLoggedIn(CurrentExchange.request(), user)).isPresent()
            && tokenLinks.verify(kind, token, null).isPresent();

        if (deleted) {
            logoutAfterDeletion();
        }

        return ActionMessage.keep(deleted, SecurityMessages::accountDeleted, SecurityMessages::accountDeletionFailed);
    }

    /**
     * Logs out after the account is deleted. A failure is only logged: the account is gone, which the user must see.
     */
    private void logoutAfterDeletion() {
        try {
            logout();
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            logger.log(WARNING, LOGOUT_AFTER_DELETION_FAILED, e);
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Starts an action which changes something: refuses it within a transaction of the application, and forgets the message of an earlier action.
     */
    private static void begin() {
        ActionMessage.forget();
        Transactions.refuse();
    }

    /**
     * Keeps the message of an action which mails a link after it checked the current password, the time of the last email change and the code.
     */
    private static boolean keepSent(boolean sent, Function<SecurityMessages, String> success) {
        if (!sent && TokenLinks.isTooSoon()) {
            ActionMessage.keepError(SecurityMessages::emailChangeTooSoon);
            return false;
        }

        return ActionMessage.keep(sent, success, Mfa.isWrongCode() ? SecurityMessages::mfaFailed : SecurityMessages::wrongPassword);
    }

    private static void forbidCaching() {
        Caching.forbid(CurrentExchange.request(), CurrentExchange.response());
    }

    /**
     * Returns whether the given user is the caller of the current request, if any.
     */
    private static boolean isCaller(SecurityUser user) {
        return CurrentExchange.findRequest().map(request -> user.getCallerUniqueId().equals(request.getRemoteUser())).orElse(false);
    }

}
