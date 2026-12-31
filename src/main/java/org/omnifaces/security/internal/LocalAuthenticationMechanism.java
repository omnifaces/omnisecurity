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

import static java.util.logging.Level.FINE;

import java.io.IOException;
import java.util.Optional;
import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanism;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.security.enterprise.authentication.mechanism.http.RememberMe;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityUser;

/**
 * Logs in against the users of the application itself: validates an email and password, or the token of a link which logs in, or takes the user of a login by a
 * provider, or whom the application itself verified, which {@link Logins} passes to {@code SecurityContext#authenticate}, and keeps the login in the session. A
 * user who needs a second step is not logged in by that, unless the application itself verified it: a {@link PendingLoginCredential} finishes the login, see
 * {@link Mfa}. A protected request without login, or a call of {@code HttpServletRequest#authenticate} without login, is redirected to the login page when it
 * is a navigation by a browser, and by a partial response when it is a Faces ajax request, which then returns to its page after login; any other gets status
 * 401. A login with remember me also sets a cookie which logs in again when the session expired, see {@link RememberMeStore}.
 * <p>
 * It is public because the expressions of {@link RememberMe} read {@link #getRememberMeCookieName(HttpMessageContext)}, {@link #getRememberMeMaxAgeSeconds()}
 * and {@link #isRotating(HttpMessageContext)} by EL.
 */
@ApplicationScoped
@SessionLogin
@RememberMe(
    cookieName = "#{self.getRememberMeCookieName(httpMessageContext)}", cookieMaxAgeSecondsExpression = "#{self.rememberMeMaxAgeSeconds}", cookieSecureOnlyExpression = "#{httpMessageContext.request.secure}", isRememberMeExpression = "#{httpMessageContext.authParameters.rememberMe or self.isRotating(httpMessageContext)}"
)
public class LocalAuthenticationMechanism implements HttpAuthenticationMechanism {

    private static final Logger logger = Logger.getLogger(LocalAuthenticationMechanism.class.getName());

    private static final String FETCH_MODE = "Sec-Fetch-Mode";
    private static final String NAVIGATE = "navigate";
    private static final String ACCEPT = "Accept";
    private static final String HTML = "text/html";

    @Inject
    private PasswordVerifier passwordVerifier;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private Mfa mfa;

    /**
     * Returns the name of the remember me cookie for the request of the given context, see {@link RememberMeCookie}.
     *
     * @param context The context of the request.
     * @return The name of the remember me cookie.
     */
    public String getRememberMeCookieName(HttpMessageContext context) {
        return RememberMeCookie.getName(context.getRequest());
    }

    /**
     * Returns how long a login with remember me lasts, in seconds.
     *
     * @return How long a login with remember me lasts, in seconds.
     */
    public int getRememberMeMaxAgeSeconds() {
        return Math.toIntExact(SecuritySettings.current().getRememberMeMaxAge().toSeconds());
    }

    /**
     * Returns whether the request of the given context logs in by a remember me cookie whose token {@link RememberMeStore} rotates, without credential, so that
     * {@link RememberMe} sets the cookie of a new token, as on login.
     *
     * @param context The context of the request.
     * @return Whether the request logs in by a remember me cookie whose token is rotated.
     */
    public boolean isRotating(HttpMessageContext context) {
        return context.getAuthParameters().getCredential() == null && RememberMeStore.getRotating(context.getRequest()).isPresent();
    }

    @Override
    public AuthenticationStatus validateRequest(HttpServletRequest request, HttpServletResponse response, HttpMessageContext context) {
        if (isRotating(context)) {
            return notifyContainerAboutLogin(context, RememberMeStore.getRotating(request));
        }

        RememberMeStore.forgetRotatedExpiry(request);
        RememberMeCookie.remove(request, response); // A valid one logs in before this.

        var credential = context.getAuthParameters().getCredential();

        if (credential instanceof UsernamePasswordCredential credentials) {
            return loginOrHoldBack(context, passwordVerifier.verify(request, credentials.getCaller(), credentials.getPasswordAsString()), true);
        }

        if (credential instanceof LinkCredential link) {
            return loginOrHoldBack(
                context,
                tokenLinks.verify(link.kind(), link.token(), link.password())
                    .filter(user -> !UnverifiedLogin.refuses(request, link.kind(), user)),
                false
            );
        }

        if (credential instanceof ProviderCredential login) {
            return loginOrHoldBack(context, Optional.of(login.user()).filter(user -> !UnverifiedLogin.refuses(request, user)), false);
        }

        if (credential instanceof PendingLoginCredential login) {
            SessionLoginInterceptor.stampBy(request, login.user());
            return notifyContainerAboutLogin(context, Optional.of(login.user()));
        }

        if (credential instanceof VerifiedUserCredential login) {
            SessionLoginInterceptor.stampByApplication(request, login.user());
            return notifyContainerAboutLogin(context, Optional.of(login.user()));
        }

        if (credential == null && (context.isProtected() || context.isAuthenticationRequest())) {
            if (Redirects.isAjax(request)) {
                SavedRequest.saveReferer(request);
                return redirectAjax(response, getLoginURL(request));
            }

            if (!isNavigation(request)) {
                return context.responseUnauthorized();
            }

            SavedRequest.save(request);
            return context.redirect(getLoginURL(request));
        }

        return context.doNothing();
    }

    /**
     * Logs in the given user whom the first step of a login verified, unless it needs a second step, see {@link Mfa#holdBack}.
     */
    private AuthenticationStatus loginOrHoldBack(HttpMessageContext context, Optional<SecurityUser> user, boolean byPassword) {
        return notifyContainerAboutLogin(context, mfa.holdBack(context.getRequest(), user, byPassword, context.getAuthParameters().isRememberMe()));
    }

    /**
     * Delegates to the default. Overridden because an interceptor such as the one of {@link RememberMe} does not intercept an inherited default method on every
     * server, notably not on OpenWebBeans.
     */
    @Override
    public void cleanSubject(HttpServletRequest request, HttpServletResponse response, HttpMessageContext context) {
        RememberMeCookie.removeAll(request, response);
        HttpAuthenticationMechanism.super.cleanSubject(request, response, context);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static AuthenticationStatus notifyContainerAboutLogin(HttpMessageContext context, Optional<SecurityUser> user) {
        return user.isPresent()
            ? context.notifyContainerAboutLogin(new CallerPrincipal(user.get().getCallerUniqueId()), user.get().getCallerGroups())
            : AuthenticationStatus.SEND_FAILURE;
    }

    private static String getLoginURL(HttpServletRequest request) {
        return SecuritySettings.urlOf(request, SecuritySettings::getLoginPage);
    }

    /**
     * Returns whether the given request is a navigation by a browser, which gets the login page: by {@code Sec-Fetch-Mode}, else by {@code Accept}. Any other
     * request, such as a script, a subresource or a non-browser client, gets status 401.
     */
    private static boolean isNavigation(HttpServletRequest request) {
        var mode = request.getHeader(FETCH_MODE);

        if (mode != null) {
            return NAVIGATE.equals(mode);
        }

        var accept = request.getHeader(ACCEPT);
        return accept != null && accept.contains(HTML);
    }

    private static AuthenticationStatus redirectAjax(HttpServletResponse response, String url) {
        try {
            Redirects.sendPartialRedirect(response, url);
        }
        catch (IOException e) {
            logger.log(FINE, "The client went away before the redirect to the login page.", e);
        }

        return AuthenticationStatus.SEND_CONTINUE;
    }

}
