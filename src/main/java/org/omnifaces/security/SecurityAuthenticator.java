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
import jakarta.security.enterprise.credential.UsernamePasswordCredential;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.internal.Redirects;
import org.omnifaces.security.internal.SavedRequest;
import org.omnifaces.security.internal.SecuritySettings;
import org.omnifaces.security.internal.TokenStores;
import org.omnifaces.security.internal.UserStores;

/**
 * Logs callers in and out, on servlet level. Usable from a servlet, a Jakarta REST resource, or any other code which has the current request and response.
 * Faces pages use the {@code security} bean instead, see {@link SecurityFacade}.
 */
@ApplicationScoped
public class SecurityAuthenticator {

    @Inject
    private SecurityContext securityContext;

    @Inject
    private UserStores userStores;

    @Inject
    private TokenStores tokenStores;

    /**
     * Creates the bean. CDI creates it: inject it rather than create it.
     */
    public SecurityAuthenticator() {
    }

    /**
     * Logs in by email and password. A caller who is logged in already is logged out first. On success, the session ID changes, so that an ID which leaked
     * before login is of no use. The page which needed login stays available to {@link #consumeContinueURL(HttpServletRequest)}.
     *
     * @param request The current request.
     * @param response The current response.
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed: it is verified against {@link SecurityUser#getPasswordHash()}.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return {@link AuthenticationStatus#SUCCESS} when logged in; {@link AuthenticationStatus#SEND_FAILURE} when the credentials are invalid or no mechanism
     * logged the caller in, without telling whether the email or the password was wrong; {@link AuthenticationStatus#SEND_CONTINUE} when a mechanism of the
     * application wrote the response already, also on a server whose {@code SecurityContext} reports that as a failure, which the caller must then leave alone.
     * Never {@link AuthenticationStatus#NOT_DONE}.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}.
     */
    public AuthenticationStatus login(HttpServletRequest request, HttpServletResponse response, String email, String password, boolean rememberMe) {
        if (rememberMe) {
            tokenStores.require();
        }

        if (email == null || password == null) {
            return AuthenticationStatus.SEND_FAILURE;
        }

        if (request.getRemoteUser() != null) {
            var savedRequest = SavedRequest.find(request);
            logout(request, response);
            savedRequest.ifPresent(url -> SavedRequest.save(request, url));
        }

        var status = securityContext
            .authenticate(
                request, response, withParams().credential(new UsernamePasswordCredential(email, password)).newAuthentication(true).rememberMe(rememberMe)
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
     * Logs in by email and password, without remember me: {@link #login(HttpServletRequest, HttpServletResponse, String, String, boolean)} with {@code false}.
     *
     * @param request The current request.
     * @param response The current response.
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @return The status, as {@link #login(HttpServletRequest, HttpServletResponse, String, String, boolean)} returns it.
     */
    public AuthenticationStatus login(HttpServletRequest request, HttpServletResponse response, String email, String password) {
        return login(request, response, email, password, false);
    }

    /**
     * Forgets every login with remember me of the given user, on all devices: deletes all its remember me tokens, so that no cookie logs in again. A session
     * which is logged in already stays logged in until it is logged out or expires. Call it e.g. after a change of the password.
     *
     * @param user The user.
     * @throws IllegalStateException When the application has no {@link SecurityTokenStore}.
     */
    public void forgetRememberMe(SecurityUser user) {
        tokenStores.get().deleteStale(user, SecurityTokenType.REMEMBER_ME);
    }

    /**
     * Logs out, and invalidates the session.
     *
     * @param request The current request.
     * @param response The current response.
     */
    public void logout(HttpServletRequest request, HttpServletResponse response) {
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
    }

    /**
     * Returns the URL to continue to after login, and forgets it: the page which needed login, else the configured {@link SecurityConfig#landingPage()}.
     *
     * @param request The current request.
     * @return The URL to continue to after login.
     */
    public String consumeContinueURL(HttpServletRequest request) {
        return SavedRequest.consume(request).orElseGet(() -> request.getContextPath() + SecuritySettings.of(request.getServletContext()).getLandingPage());
    }

    /**
     * Logs in by email and password as {@link #login(HttpServletRequest, HttpServletResponse, String, String, boolean)} does, and on success redirects to
     * {@link #consumeContinueURL(HttpServletRequest)}. A Faces ajax request gets a partial redirect. Within a Faces request, Faces redirects, and the Faces
     * response is completed whenever the response is handled, so a Faces action can call it.
     *
     * @param request The current request.
     * @param response The current response.
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @return {@code true} when the response is handled: redirected after login, or written by a mechanism of the application; {@code false} when the login
     * failed, with the response left alone, so the caller can show the login form again.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}.
     */
    public boolean loginAndContinue(HttpServletRequest request, HttpServletResponse response, String email, String password, boolean rememberMe)
        throws IOException
    {
        return switch (login(request, response, email, password, rememberMe)) {
            case SUCCESS -> {
                Redirects.redirect(request, response, consumeContinueURL(request));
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
     * Logs in by email and password, without remember me, and redirects:
     * {@link #loginAndContinue(HttpServletRequest, HttpServletResponse, String, String, boolean)} with {@code false}.
     *
     * @param request The current request.
     * @param response The current response.
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it, not hashed.
     * @return Whether the response is handled, as {@link #loginAndContinue(HttpServletRequest, HttpServletResponse, String, String, boolean)} returns it.
     * @throws IOException When the redirect fails.
     */
    public boolean loginAndContinue(HttpServletRequest request, HttpServletResponse response, String email, String password) throws IOException {
        return loginAndContinue(request, response, email, password, false);
    }

    /**
     * Logs out as {@link #logout(HttpServletRequest, HttpServletResponse)} does, and redirects to the configured {@link SecurityConfig#logoutPage()}. A Faces
     * ajax request gets a partial redirect. Within a Faces request, Faces redirects, so a Faces action can call it.
     *
     * @param request The current request.
     * @param response The current response.
     * @throws IOException When the redirect fails.
     */
    public void logoutAndContinue(HttpServletRequest request, HttpServletResponse response) throws IOException {
        logout(request, response);
        Redirects.redirect(request, response, getLogoutURL(request));
    }

    /**
     * Returns the logged-in user, by {@link SecurityUserStore#findByCallerName(String)}.
     *
     * @param request The current request.
     * @return The logged-in user, if any.
     */
    public Optional<SecurityUser> getUser(HttpServletRequest request) {
        var callerName = request.getRemoteUser();
        return callerName == null ? Optional.empty() : userStores.get().findByCallerName(callerName);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String getLogoutURL(HttpServletRequest request) {
        return request.getContextPath() + SecuritySettings.of(request.getServletContext()).getLogoutPage();
    }

}
