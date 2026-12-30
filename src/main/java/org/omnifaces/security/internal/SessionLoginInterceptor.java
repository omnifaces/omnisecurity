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
import java.time.Duration;
import java.time.Instant;
import java.util.List;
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
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Keeps the login of the intercepted mechanism in the session, and logs in by it on every request of that session. With
 * {@link SecuritySettings#isRefreshLoginOnUserChange()}, it finds the user again: it logs in with the current groups, or logs out when the user is gone, has
 * another password hash or TOTP secret, has an email which is no longer verified while verification is required, or must have MFA and has none; that last
 * reason does not apply to a user whom the application itself verified. A request for one of the {@link SecurityConfig#staticResourcePaths()} takes over the
 * outcome of the last time, when that is at most {@link #CHECK_MAX_AGE} ago, because one page asks for many of them. It never registers the session with the
 * container, so that the groups come from the user and not from the memory of the container, and a refresh never makes the container change the session ID of
 * requests which are underway. It runs before {@code RememberMe}, so that a request of a logged-in session does not use the remember me cookie, nor does one
 * which {@link #isUnload(HttpServletRequest)}. A logout ends the login of the session. With {@link SecuritySettings#isPreventPrivatePageCaching()}, it keeps
 * the responses of a logged-in session out of the cache of the browser, see {@link Caching}.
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
    private static final int FIND_ATTEMPTS = 2;
    private static final String VALIDATE_REQUEST = "validateRequest";
    private static final String CLEAN_SUBJECT = "cleanSubject";
    private static final String KEY = SessionLoginInterceptor.class.getName();
    private static final String DECISION_KEY = KEY + ".DECISION";
    private static final String BY_SESSION_KEY = KEY + ".BY_SESSION";
    private static final String CHECK_KEY = KEY + ".CHECK";
    private static final String CACHING_KEY = KEY + ".CACHING";
    private static final Duration CHECK_MAX_AGE = Duration.ofMinutes(1);
    private static final Duration CHECK_KEPT_AGE = CHECK_MAX_AGE.dividedBy(2);
    private static final String STAMP_FORMAT = "%s\n%s";
    private static final String NONE = "";
    private static final String UNLOAD_HEADER = "OmniFaces-Event";
    private static final String UNLOAD = "unload";
    private static final String UNLOAD_PARAMETER = "omnifaces.event=" + UNLOAD;
    static final String CALLER_UNIQUE_ID_HINT = "SecurityUserStore#findByCallerUniqueId must find the user by what SecurityUser#getCallerUniqueId returns.";
    private static final String USER_NOT_FOUND = "No user by caller unique ID %s after login, so the login is not kept in the session. "
        + CALLER_UNIQUE_ID_HINT;

    /**
     * The login which the session keeps.
     *
     * @param callerUniqueId The caller unique ID of the user.
     * @param groups The groups of the user at login.
     * @param stamp The stamp of the user, see {@link #stampOf(SecurityUser)}.
     * @param nextStamp The stamp which the user gets by a change which this session is making, if any, see {@link #prepareStamp}.
     * @param byApplication Whether the application itself verified the user, so that the login needs no MFA.
     * @param since When the user logged in.
     * @param end When the login ends at the latest, whatever {@link SecuritySettings#getSessionMaxAge()} is, or {@code null}: a login by the remember me cookie
     * ends with its token.
     */
    record Login(String callerUniqueId, Set<String> groups, String stamp, String nextStamp, boolean byApplication, Instant since, Instant end)
        implements
            Serializable {

        private Login withStamps(String stamp, String nextStamp) {
            return new Login(callerUniqueId, groups, stamp, nextStamp, byApplication, since, end);
        }

        private boolean isOf(SecurityUser user) {
            var current = stampOf(user);
            return current.equals(stamp) || current.equals(nextStamp);
        }

    }

    /**
     * The last time that the user of the session was found again, kept for the requests which {@link SecurityConfig#staticResourcePaths()} names.
     *
     * @param callerUniqueId The caller unique ID of the user.
     * @param groups The groups of the user at that time.
     * @param time That time.
     */
    record Check(String callerUniqueId, Set<String> groups, Instant time) implements Serializable {

        private boolean isWithin(Duration age, String callerUniqueId, Instant now) {
            return this.callerUniqueId.equals(callerUniqueId) && time.plus(age).isAfter(now);
        }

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
            var context = contextOf(invocation);

            try {
                dropPagesWhenLoggedIn(context.getRequest(), context.getResponse());
                return invocation.proceed();
            }
            finally {
                forget(context.getRequest()); // Last: a parallel request without this login would rotate the remember me token.
            }
        }

        if (!VALIDATE_REQUEST.equals(method)) {
            return invocation.proceed();
        }

        var context = contextOf(invocation);
        var request = context.getRequest();

        if (!context.getAuthParameters().isNewAuthentication()) {
            Sessions.rememberEpoch(request);
            var login = find(request);

            if (login != null || PendingLogin.find(request).isPresent()) {
                forbidCaching(context);
            }

            if (login != null && Sessions.isOwn(request)) { // In this order: a login by another request changes the epoch before it is kept.
                var groups = restore(request, login);

                if (groups != null) {
                    markBySession(request);
                    return context.notifyContainerAboutLogin(new CallerPrincipal(login.callerUniqueId()), groups);
                }
            }

            if (context.getAuthParameters().getCredential() == null && isUnload(request)) {
                return context.isProtected() ? context.responseUnauthorized() : context.doNothing();
            }
        }

        var status = invocation.proceed();

        if (status == AuthenticationStatus.SUCCESS && context.getCallerPrincipal() != null) {
            forbidCaching(context);
            keep(request, context.getCallerPrincipal().getName());
        }

        return status;
    }

    /**
     * Keeps the login of the user with the given caller unique ID in the session of the given request, with a new session ID.
     */
    private void keep(HttpServletRequest request, String callerUniqueId) {
        var user = userStores.get().findByCallerUniqueId(callerUniqueId).orElse(null);

        if (user == null) {
            Sessions.createWithNewId(request, KEY, null);
            logger.log(WARNING, () -> USER_NOT_FOUND.formatted(callerUniqueId));
            return;
        }

        var decision = request.getAttribute(DECISION_KEY) instanceof Decision decided ? decided : new Decision(stampOf(user), false);
        request.removeAttribute(DECISION_KEY);
        var login = new Login(
            callerUniqueId, Set.copyOf(user.getCallerGroups()), decision.stamp(), null, decision.byApplication(), Instant.now(), takeEnd(request)
        );
        Sessions.createWithNewId(request, KEY, login);
        markBySession(request);
    }

    /**
     * Marks the given request as logged in by the login of its session, see {@link #isCurrent}.
     */
    static void markBySession(HttpServletRequest request) {
        request.setAttribute(BY_SESSION_KEY, Boolean.TRUE);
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
     * Returns whether the password hash and the TOTP secret of the given user are still those by which the login of the given request was decided. Without such
     * a decision, e.g. by a mechanism of the application, it compares with the given other state of the user.
     */
    static boolean isDecidedBy(HttpServletRequest request, SecurityUser user, SecurityUser other) {
        var stamp = request.getAttribute(DECISION_KEY) instanceof Decision decided ? decided.stamp() : stampOf(other);
        return stamp.equals(stampOf(user));
    }

    /**
     * Returns the groups to log in with by the given login of the session of the given request: those of the login, or with
     * {@link SecuritySettings#isRefreshLoginOnUserChange()} the current ones of its user. Returns {@code null} when it logs out, because it
     * {@link #isExpired(HttpServletRequest, Login)}, or because its user is gone, has another password hash or TOTP secret, has an email which is no longer
     * verified, or must have MFA and has none unless the application itself verified the user. A request for a static file gets the groups of the last
     * {@link Check} when that is recent.
     */
    Set<String> restore(HttpServletRequest request, Login login) {
        if (isExpired(request, login)) {
            Sessions.invalidateIfAny(request);
            return null;
        }

        var settings = SecuritySettings.of(request.getServletContext());

        if (!settings.isRefreshLoginOnUserChange()) {
            return login.groups();
        }

        var now = Instant.now(); // Before the lookup, so that the check is never taken as more recent than what it found.
        var check = Sessions.find(request, CHECK_KEY, Check.class).orElse(null);

        if (check != null && isStaticResource(request, settings) && check.isWithin(CHECK_MAX_AGE, login.callerUniqueId(), now)) {
            return check.groups();
        }

        var user = findCurrent(userStores.get(), request, login.callerUniqueId());

        if (user == null || UnverifiedLogin.refuses(request, user) || needsMfa(user, login)) {
            Sessions.invalidateIfAny(request);
            return null;
        }

        var groups = Set.copyOf(user.getCallerGroups());

        if (!settings.hasStaticResourcePaths()) {
            return groups;
        }

        if (check == null || !check.isWithin(CHECK_KEPT_AGE, login.callerUniqueId(), now) || !check.groups().equals(groups)) {
            Sessions.setIfAny(request, CHECK_KEY, new Check(login.callerUniqueId(), groups, now));
        }

        return groups;
    }

    /**
     * Returns whether the given logged-in user of the given request still is logged in by the login of its session: the session was not logged out and got no
     * new ID by another request since the request started, and with {@link SecuritySettings#isRefreshLoginOnUserChange()}, the password and MFA of the user did
     * not change in another session. It is always {@code true} for a request which a mechanism of the application logged in, whose session keeps no login.
     */
    static boolean isCurrent(SecurityUserStore<SecurityUser> userStore, HttpServletRequest request, SecurityUser user) {
        if (request.getAttribute(BY_SESSION_KEY) == null) {
            return true;
        }

        if (!Sessions.isOwn(request) || find(request) == null) {
            return false;
        }

        return !SecuritySettings.of(request.getServletContext()).isRefreshLoginOnUserChange()
            || findCurrent(userStore, request, user.getCallerUniqueId()) != null;
    }

    /**
     * Lets the login of the session of the given request also accept the stamp of the given password hash and TOTP secret, which this request is about to
     * store, so that a parallel request of the same session stays logged in between the store and {@link #restamp}. When the store fails, the login keeps
     * accepting that stamp, which is harmless: the session is the one which made the change.
     */
    static void prepareStamp(HttpServletRequest request, String passwordHash, String totpSecret) {
        var login = find(request);

        if (login != null) {
            Sessions.setIfAny(request, KEY, login.withStamps(login.stamp(), stampOf(passwordHash, totpSecret)));
        }
    }

    /**
     * Gives the login of the session of the given request the stamp of the given password hash and TOTP secret, e.g. after its own password change, and changes
     * the session ID. Call {@link #prepareStamp} before the change.
     */
    static void restamp(HttpServletRequest request, String passwordHash, String totpSecret) {
        var login = find(request);

        if (login != null) {
            Sessions.setIfAny(request, KEY, login.withStamps(stampOf(passwordHash, totpSecret), null));
        }

        Sessions.changeIdIfAny(request);
    }

    /**
     * Lets the browser drop its private pages when the session of the given request is logged in, on logout, see {@link Caching#dropPages}.
     */
    static void dropPagesWhenLoggedIn(HttpServletRequest request, HttpServletResponse response) {
        if (find(request) != null && SecuritySettings.of(request.getServletContext()).isPreventPrivatePageCaching()) {
            Caching.dropPages(request, response);
        }
    }

    /**
     * Forgets the login of the session of the given request, on logout.
     */
    private static void forget(HttpServletRequest request) {
        Sessions.remove(request, KEY);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Forbids to store the response, once per request: {@link HttpServletRequest#authenticate} calls the mechanism again, after the application may have set
     * another header.
     */
    private static void forbidCaching(HttpMessageContext context) {
        var request = context.getRequest();

        if (request.getAttribute(CACHING_KEY) != null) {
            return;
        }

        request.setAttribute(CACHING_KEY, Boolean.TRUE);
        var settings = SecuritySettings.of(request.getServletContext());

        if (settings.isPreventPrivatePageCaching() && !isStaticResource(request, settings)) {
            Caching.forbidPrivate(context.getResponse());
        }
    }

    private static HttpMessageContext contextOf(InvocationContext invocation) {
        return (HttpMessageContext) invocation.getParameters()[CONTEXT_PARAMETER];
    }

    /**
     * Returns whether the session of the given request is logged out on its next request because the given logged-in user must have MFA and has none.
     */
    static boolean endsWithoutMfa(HttpServletRequest request, SecurityUser user) {
        var login = find(request);
        return login != null && needsMfa(user, login) && SecuritySettings.of(request.getServletContext()).isRefreshLoginOnUserChange();
    }

    private static boolean needsMfa(SecurityUser user, Login login) {
        return PendingLogin.needsSetup(user) && !login.byApplication();
    }

    /**
     * Returns when the login of the given request ends at the latest: with its remember me token, unless {@link SecuritySettings#isRememberMeSliding()}.
     */
    private static Instant takeEnd(HttpServletRequest request) {
        return RememberMeStore.takeSessionEnd(request)
            .filter(end -> !SecuritySettings.of(request.getServletContext()).isRememberMeSliding())
            .orElse(null);
    }

    /**
     * Returns whether OmniFaces sent the given request to destroy the view scope of a page which the user leaves. Without session there is nothing to destroy,
     * and the browser may close before it stores the cookie of a rotated remember me token: the next use of the old token would then revoke all of the user.
     * The header is absent when the view state is too long for one, e.g. when it is saved at the client.
     */
    private static boolean isUnload(HttpServletRequest request) {
        if (UNLOAD.equals(request.getHeader(UNLOAD_HEADER))) {
            return true;
        }

        var query = request.getQueryString();
        return query != null && List.of(query.split("&")).contains(UNLOAD_PARAMETER);
    }

    private static boolean isStaticResource(HttpServletRequest request, SecuritySettings settings) {
        return settings.isStaticResource(request.getServletPath(), request.getPathInfo());
    }

    /**
     * Returns whether the given login is past its end, or longer ago than {@link SecuritySettings#getSessionMaxAge()}.
     */
    private static boolean isExpired(HttpServletRequest request, Login login) {
        if (login.end() != null && login.end().isBefore(Instant.now())) {
            return true;
        }

        return SecuritySettings.of(request.getServletContext())
            .getSessionMaxAge()
            .filter(maxAge -> login.since().plus(maxAge).isBefore(Instant.now()))
            .isPresent();
    }

    private static Login find(HttpServletRequest request) {
        return Sessions.find(request, KEY, Login.class).orElse(null);
    }

    /**
     * Returns the user with the given caller unique ID when the login of the session of the given request has its stamp, else {@code null}. A parallel request
     * of the same session may change the password or the MFA between finding the user and reading the login, so on a mismatch it looks once more.
     */
    static SecurityUser findCurrent(SecurityUserStore<SecurityUser> userStore, HttpServletRequest request, String callerUniqueId) {
        for (var attempt = 0; attempt < FIND_ATTEMPTS; attempt++) {
            var user = userStore.findByCallerUniqueId(callerUniqueId).orElse(null);
            var login = find(request);

            if (user == null || login == null) {
                return null;
            }

            if (login.isOf(user)) {
                return user;
            }
        }

        return null;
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
