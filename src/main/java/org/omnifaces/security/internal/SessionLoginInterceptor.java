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

import static jakarta.interceptor.Interceptor.Priority.PLATFORM_BEFORE;
import static java.util.logging.Level.WARNING;

import java.io.Serializable;
import java.util.Objects;
import java.util.Set;
import java.util.logging.Logger;

import jakarta.annotation.Priority;
import jakarta.inject.Inject;
import jakarta.interceptor.AroundInvoke;
import jakarta.interceptor.Interceptor;
import jakarta.interceptor.InvocationContext;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityUser;

/**
 * Keeps the login of the intercepted mechanism in the session, and logs in by it on every request of that session. With
 * {@link SecuritySettings#isRefreshLoginOnUserChange()}, it finds the user again: it logs in with the current groups, or logs out when the user is gone, has
 * another password hash or TOTP secret, has an email which is no longer verified while verification is required, or must have MFA and has none; that last
 * reason does not apply to a user whom the application itself verified. It never registers the session with the container, so that the groups come from the
 * user and not from the memory of the container, and a refresh never makes the container change the session ID of requests which are underway. It runs before
 * {@code RememberMe}, so that a request of a logged-in session does not use the remember me cookie. A logout ends the login of the session.
 */
@Interceptor
@SessionLogin
@Priority(SessionLoginInterceptor.PRIORITY)
class SessionLoginInterceptor implements Serializable {

    /** The priority of this interceptor: it must stay below the one of {@code RememberMe}, {@code PLATFORM_BEFORE + 210}. */
    static final int PRIORITY = PLATFORM_BEFORE + 200;

    private static final long serialVersionUID = 1L;
    private static final Logger logger = Logger.getLogger(SessionLoginInterceptor.class.getName());
    private static final int CONTEXT_PARAMETER = 2;
    private static final String VALIDATE_REQUEST = "validateRequest";
    private static final String CLEAN_SUBJECT = "cleanSubject";
    private static final String KEY = SessionLoginInterceptor.class.getName();
    private static final String DECISION_KEY = KEY + ".DECISION";
    private static final String STAMP_FORMAT = "%s\n%s";
    private static final String NONE = "";
    private static final String USER_NOT_FOUND = "No user by caller name %s after login, so the login is not kept in the session."
        + " Override SecurityUser#getCallerName and SecurityUserStore#findByCallerName both or neither.";

    /**
     * The login which the session keeps.
     *
     * @param callerName The caller name of the user.
     * @param groups The groups of the user at login.
     * @param stamp The stamp of the user, see {@link #stampOf(SecurityUser)}.
     * @param byApplication Whether the application itself verified the user, so that the login needs no MFA.
     */
    record Login(String callerName, Set<String> groups, String stamp, boolean byApplication) implements Serializable {
    }

    /**
     * What decided the login of a request, until the session keeps it: the stamp of the user, and whether the application itself verified the user.
     */
    private record Decision(String stamp, boolean byApplication) {
    }

    @Inject
    private UserStores userStores;

    @AroundInvoke
    public Object intercept(InvocationContext invocation) throws Exception {
        var method = invocation.getMethod().getName();

        if (CLEAN_SUBJECT.equals(method)) {
            forget(contextOf(invocation).getRequest());
            return invocation.proceed();
        }

        if (!VALIDATE_REQUEST.equals(method)) {
            return invocation.proceed();
        }

        var context = contextOf(invocation);
        var request = context.getRequest();

        if (!context.getAuthParameters().isNewAuthentication()) {
            var login = find(request);

            if (login != null) {
                var groups = restore(request, login);

                if (groups != null) {
                    return context.notifyContainerAboutLogin(new CallerPrincipal(login.callerName()), groups);
                }
            }
        }

        var status = invocation.proceed();

        if (status == AuthenticationStatus.SUCCESS && context.getCallerPrincipal() != null) {
            keep(request, context.getCallerPrincipal().getName());
        }

        return status;
    }

    /**
     * Keeps the login of the user with the given caller name in the session of the given request, with a new session ID.
     */
    private void keep(HttpServletRequest request, String callerName) {
        Sessions.changeIdIfAny(request);
        var user = userStores.get().findByCallerName(callerName).orElse(null);

        if (user == null) {
            logger.log(WARNING, () -> USER_NOT_FOUND.formatted(callerName));
            return;
        }

        var decision = request.getAttribute(DECISION_KEY) instanceof Decision decided ? decided : new Decision(stampOf(user), false);
        request.removeAttribute(DECISION_KEY);
        request.getSession().setAttribute(KEY, new Login(callerName, Set.copyOf(user.getCallerGroups()), decision.stamp(), decision.byApplication()));
    }

    /**
     * Lets the login of the given request, which is decided by the given user, keep the stamp of that user: when the password or the MFA of the user changes
     * before the login is kept, the session is logged out on its next request.
     */
    static void stampBy(HttpServletRequest request, SecurityUser user) {
        request.setAttribute(DECISION_KEY, new Decision(stampOf(user), false));
    }

    /**
     * Does what {@link #stampBy(HttpServletRequest, SecurityUser)} does for a user whom the application itself verified: the session then keeps the login also
     * when the user must have MFA and has none.
     */
    static void stampByApplication(HttpServletRequest request, SecurityUser user) {
        request.setAttribute(DECISION_KEY, new Decision(stampOf(user), true));
    }

    /**
     * Returns the groups to log in with by the given login of the session of the given request: those of the login, or with
     * {@link SecuritySettings#isRefreshLoginOnUserChange()} the current ones of its user. Returns {@code null} when it logs out, because its user is gone, has
     * another password hash or TOTP secret, has an email which is no longer verified, or must have MFA and has none unless the application itself verified the
     * user.
     */
    private Set<String> restore(HttpServletRequest request, Login login) {
        if (!SecuritySettings.of(request.getServletContext()).isRefreshLoginOnUserChange()) {
            return login.groups();
        }

        var user = userStores.get().findByCallerName(login.callerName()).orElse(null);

        if (user == null || !isCurrent(request, user) || UnverifiedLogin.refuses(request, user) || PendingLogin.needsSetup(user) && !login.byApplication()) {
            var session = request.getSession(false);

            if (session != null) {
                session.invalidate();
            }

            return null;
        }

        return user.getCallerGroups();
    }

    /**
     * Gives the login of the session of the given request a new stamp of the given password hash and TOTP secret, e.g. after its own password change, and
     * changes the session ID.
     */
    static void restamp(HttpServletRequest request, String passwordHash, String totpSecret) {
        var session = request.getSession(false);

        if (session != null && session.getAttribute(KEY) instanceof Login login) {
            session.setAttribute(KEY, new Login(login.callerName(), login.groups(), stampOf(passwordHash, totpSecret), login.byApplication()));
        }

        Sessions.changeIdIfAny(request);
    }

    /**
     * Forgets the login of the session of the given request, on logout.
     */
    private static void forget(HttpServletRequest request) {
        var session = request.getSession(false);

        if (session != null) {
            session.removeAttribute(KEY);
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static HttpMessageContext contextOf(InvocationContext invocation) {
        return (HttpMessageContext) invocation.getParameters()[CONTEXT_PARAMETER];
    }

    private static Login find(HttpServletRequest request) {
        var session = request.getSession(false);
        return session != null && session.getAttribute(KEY) instanceof Login login ? login : null;
    }

    /**
     * Returns whether the stamp of the given user is the one of the login of the session of the given request. It reads the login again, because a password or
     * MFA change in a parallel request of the same session gives it a new stamp after the change is stored.
     */
    private static boolean isCurrent(HttpServletRequest request, SecurityUser user) {
        var login = find(request);
        return login != null && login.stamp().equals(stampOf(user));
    }

    /**
     * Returns the stamp of the given user, which changes with its password hash and its TOTP secret.
     */
    static String stampOf(SecurityUser user) {
        return stampOf(user.getPasswordHash(), user.getTotpSecret());
    }

    private static String stampOf(String passwordHash, String totpSecret) {
        return Tokens.hash(String.format(STAMP_FORMAT, Objects.requireNonNullElse(passwordHash, NONE), Objects.requireNonNullElse(totpSecret, NONE)));
    }

}
