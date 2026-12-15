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

import static jakarta.security.enterprise.authentication.mechanism.http.AuthenticationParameters.withParams;

import java.io.IOException;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.SecurityContext;
import jakarta.security.enterprise.credential.Credential;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;
import jakarta.servlet.ServletException;

import org.omnifaces.security.internal.CurrentExchange;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.MagicLinkCredential;
import org.omnifaces.security.internal.Redirects;
import org.omnifaces.security.internal.RememberMeStore;
import org.omnifaces.security.internal.SavedRequest;
import org.omnifaces.security.internal.SecuritySettings;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.internal.TokenStores;
import org.omnifaces.security.internal.UserStores;

/**
 * Logs callers in and out, on servlet level. Usable from a filter, a servlet, a Jakarta REST resource, a Faces action, and code which they call on their
 * thread: it finds the current request and response itself. A servlet and what it calls get them as the declared filters of the request wrapped them, those of
 * {@code web.xml}, {@code web-fragment.xml} and {@code @WebFilter}; a forward or include by a servlet keeps those. A filter gets them as they entered the
 * filter chain, not as filters before it wrapped them. Not usable from a request listener, an authentication mechanism which the container calls before the
 * filter chain, or another thread: there it throws {@link IllegalStateException}. {@link #sendMagicLink(String)}, {@link #getMagicLinkUser(String)}, the email
 * verification methods and {@link #forgetRememberMe(SecurityUser)} need no request. Faces pages use the {@code security} bean instead, see
 * {@link SecurityFacade}.
 */
@ApplicationScoped
public class SecurityAuthenticator {

    @Inject
    private SecurityContext securityContext;

    @Inject
    private UserStores userStores;

    @Inject
    private TokenStores tokenStores;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private RememberMeStore rememberMeStore;

    /**
     * Creates the bean. CDI creates it: inject it rather than create it.
     */
    public SecurityAuthenticator() {
    }

    /**
     * Logs in by the given credential: logs out first when logged in, keeps the page which needed login, and changes the session ID on success.
     */
    private AuthenticationStatus authenticate(Credential credential, boolean rememberMe) {
        var request = CurrentExchange.request();
        var response = CurrentExchange.response();

        if (request.getRemoteUser() != null) {
            var savedRequest = SavedRequest.find(request);
            logout();
            savedRequest.ifPresent(url -> SavedRequest.save(request, url));
        }

        var status = securityContext
            .authenticate(
                request, response, withParams().credential(credential).newAuthentication(true).rememberMe(rememberMe)
            );

        if (status == AuthenticationStatus.SEND_CONTINUE) {
            return AuthenticationStatus.SEND_CONTINUE;
        }

        if (status != AuthenticationStatus.SUCCESS) {
            // Liberty work around: its SecurityContext reports a continued authentication as SEND_FAILURE, see HandlerIT.
            if (response.isCommitted()) {
                return AuthenticationStatus.SEND_CONTINUE;
            }

            return AuthenticationStatus.SEND_FAILURE;
        }

        // GlassFish and Payara work around: their SecurityContext reports a mechanism which did nothing as SUCCESS, see HandlerIT.
        if (request.getUserPrincipal() == null) {
            return AuthenticationStatus.SEND_FAILURE;
        }

        if (request.getSession(false) != null) {
            request.changeSessionId();
        }

        return AuthenticationStatus.SUCCESS;
    }

    /**
     * Logs in by email and password. A caller who is logged in already is logged out first. On success, the session ID changes, so that an ID which leaked
     * before login is of no use. The page which needed login stays available to {@link #consumeContinueURL()}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed: it is verified against {@link SecurityUser#getPasswordHash()}.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return {@link AuthenticationStatus#SUCCESS} when logged in; {@link AuthenticationStatus#SEND_FAILURE} when the credentials are invalid or no mechanism
     * logged the caller in, without telling whether the email or the password was wrong; {@link AuthenticationStatus#SEND_CONTINUE} when a mechanism of the
     * application wrote the response already, also on a server whose {@code SecurityContext} reports that as a failure, which the caller must then leave alone.
     * Never {@link AuthenticationStatus#NOT_DONE}.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, or when the current thread handles no
     * request.
     */
    public AuthenticationStatus login(String email, String password, boolean rememberMe) {
        if (rememberMe) {
            tokenStores.require();
        }

        if (email == null || password == null) {
            return AuthenticationStatus.SEND_FAILURE;
        }

        return authenticate(new UsernamePasswordCredential(email, password), rememberMe);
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
     * Sends a magic link to the user with the given email, by the {@link SecurityMailer} of the application, and stores its token by the
     * {@link SecurityTokenStore} of the application. The link is the configured {@link SecurityConfig#baseURL()}, {@link SecurityConfig#magicLinkPage()} and
     * the token as request parameter {@link SecurityConfig#tokenParameter()}. It works once, within {@link SecurityConfig#magicLinkMaxAge()}, and logs in
     * without remember me. It returns at once: it creates and mails the link in the background, on the default {@code ManagedExecutorService}, so the response
     * time does not tell whether an email is registered. For an unknown email, or one which is not verified while
     * {@link SecurityConfig#emailVerificationRequired()}, it sends nothing. When creating or mailing fails, it logs a warning. Show the same response in every
     * case. A {@code #{...}} in the magic link settings and in {@link SecurityConfig#emailVerificationRequired()} is evaluated on the current thread. The
     * {@link SecurityUserStore}, {@link SecurityTokenStore} and {@link SecurityMailer} run in the background without request scope, and in a transaction of
     * their own: call this after the user is committed. Each call mails the user and replaces the earlier link, so throttle the calls per client and per email
     * in the application.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @throws IllegalStateException When {@link SecurityConfig#baseURL()} is not configured, a magic link setting is invalid, the application has not one
     * {@link SecurityMailer}, the server offers no managed executor, or the current thread is no thread of the application.
     */
    public void sendMagicLink(String email) {
        tokenLinks.send(LinkKind.MAGIC_LINK, email);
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
     * remember me.
     *
     * @param token The token of the magic link: the request parameter {@link SecurityConfig#tokenParameter()} of the {@link SecurityConfig#magicLinkPage()}.
     * @return The status, as {@link #login(String, String, boolean)} returns it; {@link AuthenticationStatus#SEND_FAILURE} when the token is unknown, used or
     * expired.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public AuthenticationStatus loginByMagicLink(String token) {
        if (token == null || token.isEmpty()) {
            return AuthenticationStatus.SEND_FAILURE;
        }

        return authenticate(new MagicLinkCredential(token), false);
    }

    /**
     * Sends an email verification link to the user with the given email, by the {@link SecurityMailer} of the application, and stores its token by the
     * {@link SecurityTokenStore} of the application, in the background as {@link #sendMagicLink(String)} does. The link is the configured
     * {@link SecurityConfig#baseURL()}, {@link SecurityConfig#emailVerificationPage()} and the token as request parameter
     * {@link SecurityConfig#tokenParameter()}. It works once, within {@link SecurityConfig#emailVerificationMaxAge()}. For an unknown email, or one which is
     * verified already, it sends nothing. Show the same response in every case. Call it after the user is committed, e.g. after sign-up, and again after the
     * email changed and {@link SecurityUser#isEmailVerified()} returns {@code false} again. Each call mails the user and replaces the earlier link, so throttle
     * the calls per client and per email in the application.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @throws IllegalStateException When {@link SecurityConfig#baseURL()} is not configured, an email verification setting is invalid, the application has not
     * one {@link SecurityMailer}, the server offers no managed executor, or the current thread is no thread of the application.
     */
    public void sendEmailVerification(String email) {
        tokenLinks.send(LinkKind.EMAIL_VERIFICATION, email);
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
     * already, and deletes the token. When {@code markEmailVerified} throws, the exception propagates, and the link stays usable. It neither logs in nor logs
     * out: whoever signed up chose the password, so the link only proves that the user controls the email.
     *
     * @param token The token of the email verification link: the request parameter {@link SecurityConfig#tokenParameter()} of the
     * {@link SecurityConfig#emailVerificationPage()}.
     * @return Whether the email is verified; {@code false} when the token is unknown, used or expired.
     */
    public boolean verifyEmail(String token) {
        return tokenLinks.verify(LinkKind.EMAIL_VERIFICATION, token).isPresent();
    }

    /**
     * Forgets every login with remember me of the given user, on all devices: deletes all its remember me tokens, so that no cookie logs in again. A session
     * which is logged in already stays logged in until it is logged out or expires. Call it e.g. after a change of the password.
     *
     * @param user The user.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}.
     */
    public void forgetRememberMe(SecurityUser user) {
        rememberMeStore.forget(user);
    }

    /**
     * Logs out, and invalidates the session. It also deletes the remember me token of a login in the same request, so its cookie no longer logs in.
     *
     * @throws IllegalStateException When the current thread handles no request.
     */
    public void logout() {
        var request = CurrentExchange.request();

        try {
            request.logout();
        }
        catch (ServletException e) {
            throw new IllegalStateException(e);
        }

        var session = request.getSession(false);

        if (session != null) {
            session.invalidate();
        }

        rememberMeStore.removeGeneratedLoginToken();
    }

    /**
     * Returns the URL to continue to after login, and forgets it: the page which needed login, else the configured {@link SecurityConfig#landingPage()}.
     *
     * @return The URL to continue to after login.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public String consumeContinueURL() {
        return SavedRequest.consumeContinueURL(CurrentExchange.request());
    }

    /**
     * Redirects as {@link #loginAndRedirect(String, String, boolean)} does after a login with the given status, and returns whether the response is handled.
     */
    private boolean redirectAfter(AuthenticationStatus status) throws IOException {
        return switch (status) {
            case SUCCESS -> {
                redirect(consumeContinueURL());
                yield true;
            }
            case SEND_CONTINUE -> {
                Redirects.completeFacesResponse();
                yield true;
            }
            default -> false;
        };
    }

    /**
     * Logs in by email and password as {@link #login(String, String, boolean)} does, and on success redirects to {@link #consumeContinueURL()}. A Faces ajax
     * request gets a partial redirect. Within a Faces request, Faces redirects, and the Faces response is completed whenever the response is handled, so a
     * Faces action can call it.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return {@code true} when the response is handled: redirected after login, or written by a mechanism of the application; {@code false} when the login
     * failed, with the response left alone, so the caller can show the login form again.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}, or when the current thread handles no
     * request.
     */
    public boolean loginAndRedirect(String email, String password, boolean rememberMe) throws IOException {
        return redirectAfter(login(email, password, rememberMe));
    }

    /**
     * Logs in by email and password, without remember me, and redirects: {@link #loginAndRedirect(String, String, boolean)} with {@code false}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @return Whether the response is handled, as {@link #loginAndRedirect(String, String, boolean)} returns it.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public boolean loginAndRedirect(String email, String password) throws IOException {
        return loginAndRedirect(email, password, false);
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
        return redirectAfter(loginByMagicLink(token));
    }

    /**
     * Logs out as {@link #logout()} does, and redirects to the configured {@link SecurityConfig#logoutPage()}. A Faces ajax request gets a partial redirect.
     * Within a Faces request, Faces redirects, so a Faces action can call it.
     *
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public void logoutAndRedirect() throws IOException {
        logout();
        redirect(SecuritySettings.urlOf(CurrentExchange.request(), SecuritySettings::getLogoutPage));
    }

    /**
     * Returns the logged-in user, by {@link SecurityUserStore#findByCallerName(String)}.
     *
     * @return The logged-in user, if any.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public Optional<SecurityUser> getUser() {
        var callerName = CurrentExchange.request().getRemoteUser();
        return callerName == null ? Optional.empty() : userStores.get().findByCallerName(callerName);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Redirects after {@link #verifyEmail(String)}: to the {@link SecurityConfig#loginPage()}, or to the {@link SecurityConfig#landingPage()} when logged in.
     */
    static void redirectAfterEmailVerification() throws IOException {
        var request = CurrentExchange.request();
        redirect(SecuritySettings.urlOf(request, request.getRemoteUser() != null ? SecuritySettings::getLandingPage : SecuritySettings::getLoginPage));
    }

    private static void redirect(String url) throws IOException {
        Redirects.redirect(CurrentExchange.request(), CurrentExchange.response(), url);
    }

}
