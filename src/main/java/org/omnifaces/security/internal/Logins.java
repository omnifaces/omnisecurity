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
package org.omnifaces.security.internal;

import static jakarta.security.enterprise.authentication.mechanism.http.AuthenticationParameters.withParams;

import java.io.IOException;
import java.util.Objects;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.SecurityContext;
import jakarta.security.enterprise.credential.Credential;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityUser;

/**
 * Logs the caller of the current request in by a credential, logs out, and redirects after login.
 */
@ApplicationScoped
public class Logins {

    @Inject
    private SecurityContext securityContext;

    @Inject
    private UserStores userStores;

    @Inject
    private RememberMeStore rememberMeStore;

    @Inject
    private Mfa mfa;

    /**
     * Logs in by the given credential: logs out first when logged in, forgets a login which waits for its second step, keeps the page which needed login and a
     * login by a provider which waits to be linked, and changes the session ID on success.
     *
     * @param credential The credential.
     * @param rememberMe Whether the login lasts beyond the session.
     * @return The status, never {@link AuthenticationStatus#NOT_DONE}.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public AuthenticationStatus login(Credential credential, boolean rememberMe) {
        var request = CurrentExchange.request();
        var response = CurrentExchange.response();

        if (request.getRemoteUser() != null) {
            var savedRequest = SavedRequest.find(request);
            var providerLink = PendingProviderLink.find(request);
            logout();
            savedRequest.ifPresent(url -> SavedRequest.save(request, url));
            providerLink.ifPresent(link -> link.save(request));
        }

        mfa.forgetPending(request);
        UnverifiedLogin.forget(request);

        var status = securityContext
            .authenticate(
                request, response, withParams().credential(credential).newAuthentication(true).rememberMe(rememberMe)
            );

        if (status == AuthenticationStatus.SEND_CONTINUE) {
            return AuthenticationStatus.SEND_CONTINUE;
        }

        if (status != AuthenticationStatus.SUCCESS) {
            // Liberty work around: its SecurityContext reports a continued authentication as SEND_FAILURE, see HandlerIT.
            // TODO: remove once fixed in every supported version: https://github.com/OpenLiberty/open-liberty/issues/36481
            if (response.isCommitted()) {
                return AuthenticationStatus.SEND_CONTINUE;
            }

            return AuthenticationStatus.SEND_FAILURE;
        }

        // GlassFish and Payara work around: their SecurityContext reports a mechanism which did nothing as SUCCESS, see HandlerIT.
        // TODO: remove once fixed in every supported version of both: https://github.com/eclipse-ee4j/glassfish/pull/26375
        // and https://github.com/jakartaee/authentication/issues/252
        if (request.getUserPrincipal() == null) {
            return AuthenticationStatus.SEND_FAILURE;
        }

        Sessions.changeIdIfAny(request);
        PendingProviderLink.offer(request);
        return AuthenticationStatus.SUCCESS;
    }

    /**
     * Logs in the given user, whom the application verified, as {@link #login(Credential, boolean)} does, with the user as stored now, and without second step.
     * When the user is gone, its password hash changed since the application found it, e.g. by a password reset, or {@link UnverifiedLogin} refuses it, it
     * leaves a login alone. A user who must have MFA and has none gets no remember me, because {@link RememberMeStore} refuses its cookie.
     *
     * @param user The user.
     * @param rememberMe Whether the login lasts beyond the session.
     * @return The status, never {@link AuthenticationStatus#NOT_DONE}.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public AuthenticationStatus loginVerifiedUser(SecurityUser user, boolean rememberMe) {
        var request = CurrentExchange.request();
        return userStores.get().findByCallerUniqueId(user.getCallerUniqueId())
            .filter(stored -> Objects.equals(stored.getPasswordHash(), user.getPasswordHash()) && !UnverifiedLogin.refuses(request, stored))
            .map(stored -> login(new VerifiedUserCredential(stored), rememberMe && !PendingLogin.needsSetup(stored)))
            .orElse(AuthenticationStatus.SEND_FAILURE);
    }

    /**
     * Logs out, invalidates the session, and deletes the remember me token of the request, before it invokes {@link HttpServletRequest#logout()}.
     *
     * @throws IllegalStateException When the current thread handles no request.
     */
    public void logout() {
        var request = CurrentExchange.request();

        try {
            SessionLoginInterceptor.dropPagesWhenLoggedIn(request, CurrentExchange.response());
            rememberMeStore.removeOwnLoginTokens();
        }
        finally {
            endSession(request); // Last: a parallel request without this login would rotate the remember me token.
        }
    }

    /**
     * Redirects after a login with the given status: to {@link #consumeNextURL(HttpServletRequest)} on success, or to the page for the second step when the
     * login waits for it.
     *
     * @param status The status.
     * @return Whether the response is handled; {@code false} when the login failed.
     * @throws IOException When the redirect fails.
     */
    public boolean redirectAfter(AuthenticationStatus status) throws IOException {
        var request = CurrentExchange.request();
        return switch (status) {
            case SUCCESS -> {
                redirectToNext();
                yield true;
            }
            case SEND_CONTINUE -> {
                Redirects.completeFacesResponse();
                yield true;
            }
            default -> {
                var waits = mfa.isStarted(request);

                if (waits) {
                    redirect(SecuritySettings.urlOf(request, SecuritySettings::getMfaPage));
                }

                yield waits;
            }
        };
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the URL to go to after login: the page which asks whether to link a login by a provider when one waits for that, else the URL of
     * {@link SavedRequest#consumeContinueURL(HttpServletRequest)}.
     *
     * @param request The request.
     * @return The URL to go to after login.
     */
    public static String consumeNextURL(HttpServletRequest request) {
        return PendingProviderLink.findOffered(request).isPresent()
            ? SecuritySettings.urlOf(request, SecuritySettings::getProviderLinkPage)
            : SavedRequest.consumeContinueURL(request);
    }

    /**
     * Redirects the current request to {@link #consumeNextURL(HttpServletRequest)}.
     *
     * @throws IOException When the redirect fails.
     */
    public static void redirectToNext() throws IOException {
        redirect(consumeNextURL(CurrentExchange.request()));
    }

    /**
     * Redirects the current request after the use of a link which verified the email or reset the password: to {@link #consumeNextURL(HttpServletRequest)} when
     * logged in, to the page for the second step when the link started a login which waits for it, else to the login page.
     *
     * @throws IOException When the redirect fails.
     */
    public static void redirectAfterLink() throws IOException {
        var request = CurrentExchange.request();

        if (request.getRemoteUser() != null) {
            redirectToNext();
        }
        else {
            redirect(SecuritySettings.urlOf(request, PendingLogin.isStarted(request) ? SecuritySettings::getMfaPage : SecuritySettings::getLoginPage));
        }
    }

    /**
     * Redirects the current request to the given URL.
     *
     * @param url The URL.
     * @throws IOException When the redirect fails.
     */
    public static void redirect(String url) throws IOException {
        Redirects.redirect(CurrentExchange.request(), CurrentExchange.response(), url);
    }

    private static void endSession(HttpServletRequest request) {
        try {
            Sessions.logout(request);
        }
        catch (ServletException e) {
            throw new IllegalStateException(e);
        }
    }

}
