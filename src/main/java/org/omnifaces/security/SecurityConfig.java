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

import static java.lang.annotation.ElementType.TYPE;
import static java.lang.annotation.RetentionPolicy.RUNTIME;

import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.Target;
import java.time.Duration;

import jakarta.enterprise.inject.Stereotype;
import jakarta.servlet.http.HttpServletRequest;

/**
 * Configures OmniSecurity. Put it on one class of the application, e.g.:
 *
 * <pre>
 * &#64;SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/")
 * public class ApplicationConfig {
 * }
 * </pre>
 * <p>
 * Every string attribute may hold expressions:
 * <ul>
 * <li>{@code ${config:some.key}}: MicroProfile Config, when the server provides it.</li>
 * <li>{@code ${env:SOME_VARIABLE}}: an environment variable.</li>
 * <li>{@code ${sys:some.property}}: a system property.</li>
 * <li>{@code ${bean.property}}: EL by the CDI beans of the application, e.g. of an {@code @ApplicationScoped} bean. The bean may not use OmniSecurity, e.g.
 * {@link SecurityAuthenticator#consumeContinueURL()}, while it is created or while its property is read.</li>
 * <li>{@code #{bean.property}}: EL. Within a Faces request, Faces evaluates it, so it can name a resource bundle of {@code faces-config.xml} and follow the
 * locale of the view, e.g. {@code #{i18n.loginFailed}}. Elsewhere, it can name the CDI beans of the application, and {@code request}. The expression ends at
 * its first <code>}</code>.</li>
 * </ul>
 * A {@code ${...}} expression is resolved once, at the latest when the application starts, so a missing value fails the deployment. Its value is cached, and
 * never scanned for expressions. A {@code #{...}} expression is evaluated on every use, so it can follow the request. Only {@link #beanName()} does not support
 * EL, and {@link #oauthCallbackPath()} does not support {@code #{...}}. An invalid value fails the deployment. An invalid value of a {@code #{...}} expression
 * throws {@link IllegalStateException} on use, except in a message, which then shows its default.
 * <p>
 * The {@code security} bean shows the messages on a Faces page. Elsewhere, {@link SecurityAuthenticator#getLastMessage()} returns the one of the last action.
 * <p>
 * Without this annotation, the defaults of its attributes apply. With it on more than one class, the deployment fails.
 */
@Documented
@Stereotype
@Retention(RUNTIME)
@Target(TYPE)
public @interface SecurityConfig {

    /**
     * Returns the EL name of the bean with the login, logout and current user, see {@link SecurityFacade}. The default is {@code security}. CDI needs it before
     * any bean exists, so it may hold {@code ${config:...}}, {@code ${env:...}} and {@code ${sys:...}}, but no EL: neither {@code ${...}} nor {@code #{...}}.
     * CDI can only find this annotation because it is a stereotype: it makes the annotated class a bean.
     *
     * @return The EL name of the {@code security} bean.
     */
    String beanName() default "security";

    /**
     * Returns the path of the login page, relative to the context root. The default is {@code /login.xhtml}. OmniSecurity redirects to it when a browser
     * navigates without login to a resource which needs login: by {@code Sec-Fetch-Mode: navigate}, else by {@code Accept: text/html}. Any other such request,
     * such as a script, a subresource, a Jakarta REST client or {@code curl}, gets status 401 instead. When the navigation was a GET request for a page, so not
     * for a frame, the {@code security} bean and {@link SecurityAuthenticator#loginAndRedirect} redirect back to it after login; elsewhere,
     * {@link SecurityAuthenticator#consumeContinueURL()} returns it. A Faces ajax request gets a partial response which redirects to the login page, and
     * returns to its page, by {@code Referer}, after login. {@link HttpServletRequest#authenticate} without login asks for login the same way; when it returns
     * {@code false}, the response is written already, so a Faces action must then call {@code FacesContext#responseComplete()}.
     * <p>
     * It must start with one slash.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The path of the login page.
     */
    String loginPage() default "/login.xhtml";

    /**
     * Returns the path to redirect to after login, relative to the context root, when no page which needs login was requested before. The default is {@code /}.
     * It is evaluated after the login, so a {@code #{...}} expression can depend on the logged-in caller, e.g.:
     *
     * <pre>
     * landingPage = "#{request.isUserInRole('ADMIN') ? '/admin/' : '/user/'}"
     * </pre>
     * <p>
     * Declare the role, by {@code <security-role>} in {@code web.xml} or by {@code @DeclareRoles}.
     * <p>
     * It can also depend on a property of your {@link SecurityUser}, such as {@code isAdmin()}, which needs no declared role:
     *
     * <pre>
     * landingPage = "#{security.user.admin ? '/admin/' : '/user/'}"
     * </pre>
     * <p>
     * It must start with one slash.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The path to redirect to after login.
     */
    String landingPage() default "/";

    /**
     * Returns the path to redirect to after logout by the {@code security} bean or by {@link SecurityAuthenticator#logoutAndRedirect}, relative to the context
     * root. The default is {@code /}. It is evaluated before the logout, so a {@code #{...}} expression can depend on the caller who logs out, as in
     * {@link #landingPage()}.
     * <p>
     * It must start with one slash.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The path to redirect to after logout.
     */
    String logoutPage() default "/";

    /**
     * Returns the message which the {@code security} bean shows when login fails. The default is {@code Login failed.} When evaluating it fails, the default is
     * shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.loginFailed}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when login fails.
     */
    String loginFailedMessage() default "Login failed.";

    /**
     * Returns the message which the {@code security} bean shows when a rate limit refuses an attempt: a login, a password change, a code, the sending of a link
     * or the use of a link, see {@link #clientRateLimit()}, {@link #loginRateLimit()}, {@link #mfaRateLimit()} and {@link #linkRateLimit()}. The default is
     * {@code Too many attempts. Try again later.} It tells nothing about whether an email is registered: unknown emails count as well. When evaluating it
     * fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.tooManyAttempts}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when a rate limit refuses an attempt.
     */
    String tooManyAttemptsMessage() default "Too many attempts. Try again later.";

    /**
     * Returns the iterations of the PBKDF2 hashes which OmniSecurity makes, when the application has no {@link SecurityPasswordHasher}. The default is
     * {@code 600000}, as per OWASP for PBKDF2 with HMAC-SHA256. A stored hash with fewer iterations is replaced on the next successful login. It must be at
     * least 1,024, as Jakarta Security requires of {@code Pbkdf2PasswordHash}; this is checked when the application starts, also when the application has its
     * own {@link SecurityPasswordHasher}. Fewer than the default logs a warning when the application starts, and is discouraged: it makes passwords quicker to
     * guess for whoever steals the hashes.
     *
     * @return The iterations of the PBKDF2 hashes.
     */
    int passwordHashIterations() default 600_000;

    /**
     * Returns whether every request of a logged-in session finds the user again, by {@link SecurityUserStore#findByCallerUniqueId(String)}. It must be
     * {@code true} or {@code false}.
     * <p>
     * When {@code true}, the default, a change of the groups of a user applies from the next request of each of its sessions, and a session is logged out on
     * its next request when its user is gone, has another password hash or MFA secret, has an email which is no longer verified while
     * {@link #emailVerificationRequired()}, or must have MFA and has none; that last reason does not apply to a login by
     * {@link SecurityAuthenticator#loginVerifiedUser(SecurityUser, boolean)}. So a password change or reset logs out the other sessions of the user. That costs
     * one lookup per request of a logged-in session, also for a static file such as an image, so keep the column of the caller unique ID indexed. The
     * {@link #refreshLoginExcludedPaths()} do without most of the time. When the application caches the lookup, use a cache which every node sees changed, else
     * a session on another node sees a change only once its cache entry expires, and a login there fails after a password change until then. The password hash
     * changes also when a login replaces an outdated one, see {@link #passwordHashIterations()}: the other sessions of the user are then logged out as well. A
     * change of the caller unique ID logs out every session of the user, its own included, see {@link SecurityUser#getCallerUniqueId()}.
     * <p>
     * When {@code false}, a session keeps the groups of its login until it is logged out or expires, and checks none of these. That is discouraged: a thief who
     * is logged in then stays so after a password change, a password reset or a block of the user.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return Whether every request of a logged-in session finds the user again.
     * @implNote This is a string instead of a boolean, so that it can hold an expression.
     */
    String refreshLoginOnUserChange() default "true";

    /**
     * Returns the URL patterns of the requests which do not find the user again, see {@link #refreshLoginOnUserChange()}, when another request of the session
     * did so less than a minute ago. They get the groups which the user had then. So the images, scripts and stylesheets of a page cost no lookup of their own,
     * and a change of the user, such as another password or group, applies to them within a minute. The login itself is not skipped: such a request still has
     * the logged-in user, and a protected one still needs it.
     * <p>
     * The default is {@code /jakarta.faces.resource/*}, the resources of Faces. A value replaces the default, so repeat it to keep it, e.g. {@code {
     * "/jakarta.faces.resource/*", "/static/*" }}. {@code {}} excludes nothing. Name only paths of static files: a page or a servlet would show the earlier
     * groups for up to a minute.
     * <p>
     * Each must be a path which starts with a slash and ends with {@code /*}, or an extension such as {@code *.png}. It is compared with the path after the
     * context path, and also with the path after the prefix of a servlet which is mapped by prefix, such as {@code /faces/*}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The URL patterns of the requests which do not find the user again within a minute.
     */
    String[] refreshLoginExcludedPaths() default "/jakarta.faces.resource/*";

    /**
     * Returns how long a session stays logged in at most, also when it stays in use, as {@link Duration#parse(CharSequence)} takes it, or {@code 0} for no
     * maximum. The default is {@code P30D}, 30 days, which NIST SP 800-63B-4 advises as the most when one factor is enough; use {@code P1D} when every user
     * must have MFA. It must be at least one minute, and at most one year, {@code P365D}. {@code 0} is discouraged: a thief of a session could then use it
     * without end.
     * <p>
     * It counts from the login; a password change or turning MFA on or off does not start it again. The first request after it logs the session out, so the
     * user must log in again, unless a remember me cookie does so. That one lasts for {@link #rememberMeMaxAge()}, so do not set that longer. A session which
     * the cookie logged in ends no later than that, see {@link #rememberMeSliding()}. A session which is not in use ends earlier, by the session timeout of the
     * application.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return How long a session stays logged in at most.
     */
    String sessionMaxAge() default "P30D";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#changePassword(String, String)} changed the password. The default
     * is {@code Your password is changed.} When evaluating it fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.passwordChanged}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after the password is changed.
     */
    String passwordChangedMessage() default "Your password is changed.";

    /**
     * Returns the message which the {@code security} bean shows when {@link SecurityFacade#changePassword(String, String)} or another method which asks for the
     * current password, such as {@link SecurityFacade#sendEmailChange(String, String)}, failed, because that password is wrong. The default is
     * {@code The current password is wrong.} When evaluating it fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.wrongPassword}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when the current password is wrong.
     */
    String wrongPasswordMessage() default "The current password is wrong.";

    /**
     * Returns the most attempts per client within a time window, as a number, a slash and a duration as {@link Duration#parse(CharSequence)} takes it, or
     * {@code 0} for no limit. The default is {@code 20/PT1M}, 20 per minute. It allows at most 1,000 attempts per window; for more, set it to {@code 0} and
     * limit in front of the application. It counts every password login, also by {@link SecurityAuthenticator#changePassword(String, String)},
     * {@link SecurityAuthenticator#sendEmailChange(String, String)}, {@link SecurityAuthenticator#enableMfa(String, String)} and
     * {@link SecurityAuthenticator#createProviderLinkURI(String, String)}, every code, every sending of a link, every
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}, every use of a link, and every callback of a provider for a login which waits
     * for it, together, by the IP address of the client, {@code HttpServletRequest#getRemoteAddr()}: an IPv6 address by its {@code /56} network prefix, which
     * one client usually has as a whole, and an IPv4-mapped IPv6 address, or one in the NAT64 prefix {@code 64:ff9b::/96}, by its IPv4 address. {@code 0} is
     * discouraged, unless something in front of the application limits the same. It caps the work which one client causes: hashing or checking a password costs
     * a lot of CPU on purpose, see {@link #passwordHashIterations()}. Users behind one router share one IP address, so keep it generous.
     * <p>
     * OmniSecurity never reads the {@code X-Forwarded-For} header itself as this is tamperable. Behind a reverse proxy, let the server take the IP address of
     * the client from that header, and let the proxy overwrite the header rather than append to it. A call outside a request has no IP address, and only counts
     * by email. The window must be at least one second and at most one day. See {@link SecurityRateLimiter} for where it counts.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The most attempts per client within a time window.
     */
    String clientRateLimit() default "20/PT1M";

    /**
     * Returns the most password logins per email within a time window, also by {@link SecurityAuthenticator#changePassword(String, String)},
     * {@link SecurityAuthenticator#sendEmailChange(String, String)}, {@link SecurityAuthenticator#enableMfa(String, String)} and
     * {@link SecurityAuthenticator#createProviderLinkURI(String, String)}, in the format of {@link #clientRateLimit()}, or {@code 0} for no limit. The default
     * is {@code 10/PT1M}, 10 per minute. It stops an attacker who tries many passwords for one account from many IP addresses, so {@code 0} is discouraged. It
     * does not disable the password after 100 failures in a row, as NIST SP 800-63B-4 asks: see {@link #maxLoginFailures()} for that. It counts by the given
     * email, and also by the email of the user it finds, so that every spelling which the {@link SecurityUserStore} finds for one user counts together; the
     * latter refuses as a wrong password does, so that it tells nothing about whether an email is registered. Unknown emails count as well; only a well-formed
     * email gets a counter. A {@code +tag} in the local part of an email does not count, so that the aliases of a mailbox count together, e.g.
     * {@code john+shop@example.com} as {@code john@example.com}; the user is still found by the email with its tag, unless your
     * {@link SecurityUserStore#findByEmail(String)} drops it. It refuses only the password login: a login by remember me, by magic link, by a provider or by a
     * check of the application goes on, so whoever exhausts it cannot lock the user out. The {@code security} bean shows the {@link #tooManyAttemptsMessage()};
     * {@link SecurityAuthenticator#login(String, String, boolean)} returns {@code SEND_FAILURE}, as for a wrong password.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The most password logins per email within a time window.
     */
    String loginRateLimit() default "10/PT1M";

    /**
     * Returns after how many failures in a row the password of a user is blocked, or {@code 0} for never. The default is {@code 0}. NIST SP 800-63B-4 asks for
     * at most {@code 100}. It must be at most 1,000. A wrong password counts, and so does a wrong MFA code of the user, also of a logged-in one. A code which
     * confirms the setup of MFA does not count. The right password of a user without MFA sets the count back to zero, at login and wherever the current
     * password is asked, and so does a right MFA code of a user who has MFA.
     * <p>
     * <strong>Only a password reset unblocks the password; waiting does not.</strong> So offer one by {@link SecurityAuthenticator#sendPasswordReset(String)}.
     * The undo of an email change, which sets a new password too, also unblocks it, and an administrator can do so when your application calls
     * {@link SecurityUserStore#resetLoginFailures(SecurityUser)}. A blocked password is refused as a wrong one, also when it is right, so that it does not tell
     * whether the email is registered. A login by magic link, by a provider, by remember me or by a check of the application goes on, its MFA code included,
     * and so does a session, but it cannot turn MFA off or replace the recovery codes.
     * <p>
     * Whoever knows the email of a user can block the password by wrong ones, as fast as {@link #loginRateLimit()} lets through: that is why it is off by
     * default. In contrast to that limit, the count is kept by the {@link SecurityUserStore}, so it survives a restart, and all nodes share it. It needs
     * {@link SecurityUser#getLoginFailures()}, {@link SecurityUserStore#addLoginFailure(SecurityUser)} and
     * {@link SecurityUserStore#resetLoginFailures(SecurityUser)}: the application does not start without them, unless a producer creates the store or its user
     * type is an interface or abstract, then the first call of a missing one throws. A wrong password of a registered email then costs a write to the
     * {@link SecurityUserStore} and that of an unknown email does not, so who measures many logins may learn whether an email is registered.
     *
     * @return After how many failures in a row the password of a user is blocked.
     */
    int maxLoginFailures() default 0;

    /**
     * Returns the most counters which OmniSecurity keeps in the memory of each node for the rate limits, when the application has no
     * {@link SecurityRateLimiter}: one per client, per email, per user and per limit, and a password login or the sending of a link may take two per email, see
     * {@link #loginRateLimit()} and {@link #linkRateLimit()}. The default is {@code 100000}. When that many are in use and none has expired, an attempt which
     * needs a new counter is refused, so that filling the counters does not bypass a limit, while the clients and emails which have a counter go on as usual.
     * Whoever has many IP addresses can so lock out new clients until the counters expire. Raise it on a large site, or count in a store which every node
     * shares. It must be at least 1,000; this is checked when the application starts, also when the application has its own {@link SecurityRateLimiter}.
     *
     * @return The most counters which OmniSecurity keeps in memory for the rate limits.
     */
    int rateLimitMaxCounters() default 100_000;

    /**
     * Returns how long a login with remember me lasts, as {@link Duration#parse(CharSequence)} takes it: in days, hours, minutes and seconds, without months or
     * years. The default is {@code P30D}, 30 days. It must be at least one day, longer than a usual session, and at most one year, {@code P365D}. A login with
     * remember me, e.g. by {@link SecurityAuthenticator#login(String, String, boolean)}, stores a token by the {@link SecurityTokenStore} of the application,
     * and sets it as cookie. When the session expired, the cookie logs in again, and replaces the token by a new one, see
     * {@link SecurityTokenType#REMEMBER_ME_ROTATED}. The new one expires when the old one would, so this time counts from the login itself, unless
     * {@link #rememberMeSliding()} is {@code true}. Logout deletes the token, or all those of the user when another request replaced it already; its cookie is
     * removed on logout or on its next use. A {@code #{...}} in it must give the same value for all requests of a user: the replaced token is recognized by its
     * expiry, so requests which are sent with one cookie at the same time and see different values are taken as theft.
     * <p>
     * OmniSecurity does this by {@code jakarta.security.enterprise.authentication.mechanism.http.RememberMe} of Jakarta Security. Its cookie is
     * {@code JREMEMBERMEID}, {@code HttpOnly}, and {@code Secure} on a secure request, as {@code HttpServletRequest#isSecure()} tells. Behind a proxy which
     * terminates TLS, configure the server to take the forwarded protocol, else the cookie goes out without {@code Secure}. Jakarta Security offers no
     * {@code SameSite} for it, so the default of the browser applies. OmniSecurity provides the {@code RememberMeIdentityStore} for it: an application with its
     * own fails to start.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return How long a login with remember me lasts.
     */
    String rememberMeMaxAge() default "P30D";

    /**
     * Returns whether each login by the remember me cookie starts the {@link #rememberMeMaxAge()} again. It must be {@code true} or {@code false}.
     * <p>
     * The default is {@code false}: the user must log in again when that time has passed since the login, as NIST SP 800-63B-4 advises after at most 30 days
     * when one factor is enough. A session which the cookie logged in ends at that moment as well. When several requests come with the same cookie at the same
     * time, only one of them knows that moment; a session which another one logged in ends within 8 hours, and the cookie then logs in again. A session which
     * was logged in otherwise ends by {@link #sessionMaxAge()}.
     * <p>
     * When {@code true}, whoever comes back within that time stays logged in, without an absolute maximum. That also holds for a thief of the cookie, until the
     * user comes back with the replaced one, logs out, or changes the password.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return Whether each login by the remember me cookie starts the {@link #rememberMeMaxAge()} again.
     * @implNote This is a string instead of a boolean, so that it can hold an expression.
     */
    String rememberMeSliding() default "false";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#forgetRememberMe()}. The default is
     * {@code All your devices are forgotten.} When evaluating it fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.rememberMeForgotten}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it forgets every remember me.
     */
    String rememberMeForgottenMessage() default "All your devices are forgotten.";

    /**
     * Returns the absolute URL of the application, e.g. {@code https://example.com/app}, which the links of
     * {@link SecurityAuthenticator#sendEmailVerification(String)}, {@link SecurityAuthenticator#sendPasswordReset(String)} and
     * {@link SecurityAuthenticator#sendEmailChange(String, String)}, {@link SecurityAuthenticator#sendMagicLink(String)}, and the redirect URIs of the
     * {@link #oauthProviders()}, start with, and whose origin {@link #refuseCrossSiteRequests()} allows. There is none by default. OmniSecurity never takes it
     * from the request, whose {@code Host} header the client chooses. A {@code #{...}} in it is evaluated on the thread which calls them. It must be an
     * absolute {@code http} or {@code https} URL without query, fragment or user info; trailing slashes are dropped. Without it, no link can be created, and
     * {@link #refuseCrossSiteRequests()} has only the {@code Sec-Fetch-Site} header to go by. With it, the application must have a {@link SecurityTokenStore},
     * which is checked when the application starts, unless it has {@link #oauthProviders()} and no {@link SecurityMailer}. Use {@code https} in production: a
     * magic link logs in, so it must not travel in clear text. An {@code http} URL on a host which is not local, such as {@code localhost} or a private network
     * address, logs a warning.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The absolute URL of the application.
     */
    String baseURL() default "";

    /**
     * Returns whether to refuse a cross-site request. When not empty, it must be {@code true} or {@code false}.
     * <p>
     * The default, empty, is {@code true}. Another site can let the browser of a logged-in user send such a request, e.g. to log out or to unlink a provider
     * (CSRF). Faces protects its forms by the view state, but only when that is saved at the server, and the view is not stateless; a servlet and a REST
     * endpoint have no such protection.
     * <p>
     * When {@code true}, each request but {@code GET}, {@code HEAD}, {@code OPTIONS} and {@code TRACE}, and each WebSocket handshake, gets status 403, before
     * any filter of the application runs, unless one of these applies:
     * <ul>
     * <li>Its {@code Sec-Fetch-Site} header is {@code same-origin} or {@code none}: the browser tells that it comes from the application itself, or from the
     * user. This is also how it works at {@code localhost} during development, whatever the {@link #baseURL()} is.</li>
     * <li>Its {@code Origin} header is the origin of the {@link #baseURL()}, or one of the {@link #additionalAllowedOrigins()}. This is how it works in an old
     * browser, and over {@code http} on another host than {@code localhost}, where a browser sends no {@code Sec-Fetch-Site}.</li>
     * <li>It has neither header: it comes from another client than a browser.</li>
     * <li>It is a WebSocket handshake whose {@code Origin} header has the host and port of its {@code Host} header, unless that origin is {@code http} while
     * the request is secure. Not every browser sends {@code Sec-Fetch-Site} with a handshake.</li>
     * <li>It has no {@code Sec-Fetch-Site} header, and there is no {@link #baseURL()} to compare its {@code Origin} header with. So set the {@link #baseURL()}
     * to protect the users of such a browser as well.</li>
     * </ul>
     * An explicit {@code false} is discouraged: another site can then post to a servlet or a REST endpoint in the name of a logged-in user. When another site
     * has to post to the application via the browser, e.g. the payment page of a provider, add its origin to the {@link #additionalAllowedOrigins()}. It does
     * not protect any other {@code GET}, so never let one change anything. Some servers forward a refused {@code POST} as a {@code POST} to the error page of
     * the application for status 403; the response is then empty, without that page.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return Whether to refuse a cross-site request.
     * @implNote This is a string instead of a boolean, so that it can hold an expression.
     */
    String refuseCrossSiteRequests() default "";

    /**
     * Returns the origins which {@link #refuseCrossSiteRequests()} allows <strong>on top of</strong> the one of the {@link #baseURL()}, e.g.
     * {@code https://app.example.com} for a frontend of your own on another host. The origin of the {@link #baseURL()} is always allowed, so do not repeat it
     * here. The default is none: only the {@link #baseURL()}.
     * <p>
     * Each must be an {@code http} or {@code https} URL of only a scheme, a host and optionally a port. A subdomain is another origin, and there are no
     * wildcards. Whoever controls such an origin can act for each logged-in user, so name only your own, or one which you trust to act for each logged-in user.
     * A page which sends the {@code Origin} header {@code null}, e.g. by the referrer policy {@code no-referrer}, cannot be allowed. This does not let a script
     * there read the response: for that, the application needs CORS headers as well.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The origins which are allowed on top of the one of the {@link #baseURL()}.
     */
    String[] additionalAllowedOrigins() default {};

    /**
     * Returns the name of the request parameter with the token of a link: of an email verification link, see {@link #emailVerificationPage()}, of a password
     * reset link, see {@link #passwordResetPage()}, of an email change link, see {@link #emailChangePage()}, of a link which undoes an email change, see
     * {@link #emailChangeUndoPage()}, and of a magic link, see {@link #magicLinkPage()}. It is {@code token} by default. Change it when such a page has a
     * request parameter {@code token} of its own. It must consist of letters, digits, {@code -}, {@code .}, {@code _} or {@code ~}. The page reads the token by
     * this name, e.g. {@code #{param.code}} for {@code code}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     * <p>
     * A fixed name or a {@code ${...}} is strongly recommended. Use {@code #{...}} only for application scoped configuration which differs per tenant, by a CDI
     * bean or {@code request}. It is evaluated on the thread which calls the {@code send...} method; when {@link SecurePassword} checks a password; and on
     * every GET request with a query string, before the filters of the application and outside Faces. When it fails there, or gives an invalid name, the
     * request fails. The link and the request which opens it must get the same name, else the link is not recognized: it does not log in by itself, and its
     * page lacks the headers which protect the token. The page reads the token by the same expression, e.g. {@code #{param[tenant.tokenParameter]}}, and the
     * hidden input of its form has that name.
     *
     * @return The name of the request parameter with the token of a link.
     */
    String tokenParameter() default "token";

    /**
     * Returns the most links of one kind sent per email within a time window, in the format of {@link #clientRateLimit()}, or {@code 0} for no limit. The kinds
     * are email verification, together with sign-up, password reset, email change and magic link. The default is {@code 3/PT15M}, 3 per 15 minutes. Each link
     * costs a mail and replaces the earlier link of its kind, so it stops whoever floods the mailbox of a user, and {@code 0} is discouraged. Each kind counts
     * apart, so that whoever uses up the limit of one kind for a user cannot stop another kind, and the last password reset or magic link is then in the
     * mailbox of the user. It counts apart from {@link #loginRateLimit()}, so that the sending of links cannot block the password login of the user, nor the
     * other way round. It counts by the given email, and in the background also by the email of the user it finds, where it sends nothing more once over the
     * limit, without telling. Unknown emails count as well; only a well-formed email gets a counter. A {@code +tag} does not count, as with
     * {@link #loginRateLimit()}. An email change counts by the new email, and by the current one with a counter of its own. The {@code security} bean shows the
     * {@link #tooManyAttemptsMessage()}; the {@code send...} methods of {@link SecurityAuthenticator} and
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)} return {@code false}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which calls the {@code send...} method or
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}; any other only once when the application starts.
     *
     * @return The most links of one kind sent per email within a time window.
     */
    String linkRateLimit() default "3/PT15M";

    /**
     * Returns whether a login needs a verified email, see {@link SecurityUser#isEmailVerified()}. It must be {@code true} or {@code false}.
     * <p>
     * When {@code true}, the default, a user whose email is not verified cannot log in: a password login fails, also when the password matches, and only then
     * the {@code security} bean shows the {@link #emailNotVerifiedMessage()} instead of the {@link #loginFailedMessage()}; such a user gets no magic link, and
     * a login by magic link, by a provider, by a check of the application or by remember me fails. Someone who signs up with the email of another person thus
     * cannot log in, as long as that person does not verify the email. With {@link #refreshLoginOnUserChange()}, a logged-in session of a user whose email is
     * no longer verified is logged out on its next request.
     * <p>
     * When {@code false}, the application decides what a user whose email is not verified may do. That is discouraged: anybody can then sign up with the email
     * of another person, and use the account in the name of that person. Only turning MFA on always needs a verified email, see
     * {@link SecurityAuthenticator#enableMfa(String, String)}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which logs in, and on the thread which calls
     * {@link SecurityAuthenticator#sendMagicLink(String)}; any other only once when the application starts.
     *
     * @return Whether a login needs a verified email.
     * @implNote This is a string instead of a boolean, so that it can hold an expression.
     */
    String emailVerificationRequired() default "true";

    /**
     * Returns the path of the page which an email verification link opens, relative to the context root, with the token as request parameter
     * {@link #tokenParameter()}. Defaults to the {@link #loginPage()}. The page verifies the email by a button, e.g.:
     *
     * <pre>
     * &lt;h:form&gt;
     *     &lt;input type="hidden" name="token" value="#{param.token}" /&gt;
     *     &lt;h:commandButton value="Verify" action="#{security.verifyEmail(param.token)}"&gt;
     *         &lt;f:ajax execute="@form" render=":messages" /&gt;
     *     &lt;/h:commandButton&gt;
     * &lt;/h:form&gt;
     * </pre>
     * <p>
     * Its response to a GET request with a token has the same headers as the {@link #magicLinkPage()}. It must be a normalized path which starts with one
     * slash, without fragment.
     * <p>
     * A {@code #{...}} value is evaluated on every use: on every such request, and also by {@link SecurityAuthenticator#sendEmailVerification(String)} and
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}, on the thread which calls it; any other only once when the application starts.
     * <p>
     * It may be a folder with a welcome file, e.g. {@code /verify/}.
     *
     * @return The path of the page which an email verification link opens.
     */
    String emailVerificationPage() default "";

    /**
     * Returns how long an email verification link works, as {@link Duration#parse(CharSequence)} takes it. The default is {@code P1D}, one day. It must be at
     * least one minute, and at most seven days.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which calls {@link SecurityAuthenticator#sendEmailVerification(String)} or
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}; any other only once when the application starts.
     *
     * @return How long an email verification link works.
     */
    String emailVerificationMaxAge() default "P1D";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#sendEmailVerification(String)}, whether the email is registered and
     * not verified yet or not, unless a rate limit refuses it, see {@link #tooManyAttemptsMessage()}. The default is
     * {@code When the email is registered and not verified yet, a verification link is on its way.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailVerificationSent}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it sends an email verification link.
     */
    String emailVerificationSentMessage() default "When the email is registered and not verified yet, a verification link is on its way.";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#verifyEmail(String)} verified the email. The default is
     * {@code Your email is verified.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailVerified}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it verified the email.
     */
    String emailVerifiedMessage() default "Your email is verified.";

    /**
     * Returns the message which the {@code security} bean shows when a password login fails because the email is not verified, see
     * {@link #emailVerificationRequired()}, or when a login fails because the user must set up MFA, which needs a verified email. The default is
     * {@code Your email is not verified yet. Open the link in the verification mail.} It shows only when the password matches, or the magic link is valid, so
     * it tells nothing to another caller. It also shows after a login by a provider which did not verify the email, when the application has no
     * {@link SecurityMailer}, whether the email is registered or not.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailNotVerified}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when the email is not verified.
     */
    String emailNotVerifiedMessage() default "Your email is not verified yet. Open the link in the verification mail.";

    /**
     * Returns whether verifying the email by a link also logs in. It must be {@code true} or {@code false}.
     * <p>
     * When {@code true}, {@link SecurityAuthenticator#verifyEmail(String)} logs in as {@link SecurityAuthenticator#loginByMagicLink(String)} does, and the
     * {@code security} bean then redirects as after login. A caller who is logged in as the user already stays so, and one who is logged in as another user is
     * logged out first; with an invalid token, the caller stays logged in, unless the same link is used up at the same time.
     * <p>
     * {@code false}, the default, is recommended. With {@code true}, the link becomes a login link of its own, with these risks:
     * <ul>
     * <li>Whoever signs up with the email of another person chooses the password. When that person opens the link, they are logged in to an account of which
     * the other knows the password, and may store data there.</li>
     * <li>One click on a link which an attacker sends, to the account of the attacker, logs the victim in as the attacker (login CSRF).</li>
     * <li>A link works a day by default, and up to seven days, much longer than a magic link, so a leaked link logs in longer.</li>
     * <li>The login skips the login form, and with it whatever the application adds there, such as a captcha or a second factor of its own. MFA by
     * {@link #mfaPage()} is not skipped.</li>
     * </ul>
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which verifies; any other only once when the application starts.
     *
     * @return Whether verifying the email by a link also logs in.
     * @implNote This is a string instead of a boolean, so that it can hold an expression.
     */
    String emailVerificationAutoLogin() default "false";

    /**
     * Returns the path of the page which a password reset link opens, relative to the context root, with the token as request parameter
     * {@link #tokenParameter()}. Defaults to the {@link #loginPage()}. The page sets the new password by a form, e.g.:
     *
     * <pre>
     * &lt;h:form&gt;
     *     &lt;input type="hidden" name="token" value="#{param.token}" /&gt;
     *     &lt;h:inputSecret value="#{yourResetPasswordBacking.password}" required="true" /&gt;
     *     &lt;h:commandButton value="Reset" action="#{security.resetPassword(param.token, yourResetPasswordBacking.password)}"&gt;
     *         &lt;f:ajax execute="@form" render=":messages" /&gt;
     *     &lt;/h:commandButton&gt;
     * &lt;/h:form&gt;
     * </pre>
     * <p>
     * Its response to a GET request with a token has the same headers as the {@link #magicLinkPage()}. It must be a normalized path which starts with one
     * slash, without fragment.
     * <p>
     * A {@code #{...}} value is evaluated on every use: on every such request, and also by {@link SecurityAuthenticator#sendPasswordReset(String)} and
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}, on the thread which calls it; any other only once when the application starts.
     * <p>
     * It may be a folder with a welcome file, e.g. {@code /reset/}.
     *
     * @return The path of the page which a password reset link opens.
     */
    String passwordResetPage() default "";

    /**
     * Returns how long a password reset link works, as {@link Duration#parse(CharSequence)} takes it. The default is {@code PT1H}, one hour. It must be at
     * least one minute, and at most one day.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which calls {@link SecurityAuthenticator#sendPasswordReset(String)} or
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}; any other only once when the application starts.
     *
     * @return How long a password reset link works.
     */
    String passwordResetMaxAge() default "PT1H";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#sendPasswordReset(String)}, whether the email is registered or not,
     * unless a rate limit refuses it, see {@link #tooManyAttemptsMessage()}. The default is
     * {@code When the email is registered, a password reset link is on its way.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.passwordResetSent}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it sends a password reset link.
     */
    String passwordResetSentMessage() default "When the email is registered, a password reset link is on its way.";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#resetPassword(String, String)} set the new password. The default is
     * {@code Your password is reset.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.passwordReset}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it set the new password.
     */
    String passwordResetMessage() default "Your password is reset.";

    /**
     * Returns whether setting a new password by a link also logs in. It must be {@code true} or {@code false}.
     * <p>
     * When {@code true}, {@link SecurityAuthenticator#resetPassword(String, String)} logs in as {@link SecurityAuthenticator#loginByMagicLink(String)} does,
     * and the {@code security} bean then redirects as after login. A caller who is logged in already is logged out first; with an invalid token, the caller
     * stays logged in, unless the same link is used up at the same time.
     * <p>
     * {@code false}, the default, is recommended, as the OWASP Forgot Password Cheat Sheet advises. With {@code true}, the link becomes a login link of its
     * own, with these risks:
     * <ul>
     * <li>The login skips the login form, and with it whatever the application adds there, such as a captcha or a second factor of its own. Whoever can read
     * the mail of the user can then take over the account without it. MFA by {@link #mfaPage()} is not skipped.</li>
     * <li>A link to the account of an attacker, which the attacker sends, logs the victim in as the attacker once the victim sets a password (login CSRF).</li>
     * <li>It adds a login path next to the login form, with its own handling of the session.</li>
     * </ul>
     * With {@code false}, the user logs in by the login form with the new password, which also lets the browser offer to save it.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which resets; any other only once when the application starts.
     *
     * @return Whether setting a new password by a link also logs in.
     * @implNote This is a string instead of a boolean, so that it can hold an expression.
     */
    String passwordResetAutoLogin() default "false";

    /**
     * Returns the path of the page which an email change link opens, relative to the context root, with the token as request parameter
     * {@link #tokenParameter()}. It has no default, and {@link SecurityAuthenticator#sendEmailChange(String, String)} needs it. The user must be logged in
     * there, so protect the page by a security constraint: on another device, the login then returns to the link by itself. The page changes the email by a
     * button, e.g.:
     *
     * <pre>
     * &lt;h:form&gt;
     *     &lt;input type="hidden" name="token" value="#{param.token}" /&gt;
     *     &lt;h:commandButton value="Change my email to #{security.getEmailChange(param.token)}" action="#{security.changeEmail(param.token)}"&gt;
     *         &lt;f:ajax execute="@form" render=":messages" /&gt;
     *     &lt;/h:commandButton&gt;
     * &lt;/h:form&gt;
     * </pre>
     * <p>
     * Its response to a GET request with a token has the same headers as the {@link #magicLinkPage()}. It must be a normalized path which starts with one
     * slash, without fragment.
     * <p>
     * A {@code #{...}} value is evaluated on every use: on every such request, and also by {@link SecurityAuthenticator#sendEmailChange(String, String)}, on
     * the thread which calls it; any other only once when the application starts.
     * <p>
     * It may be a folder with a welcome file, e.g. {@code /user/email/}.
     *
     * @return The path of the page which an email change link opens.
     */
    String emailChangePage() default "";

    /**
     * Returns how long an email change link works, as {@link Duration#parse(CharSequence)} takes it. The default is {@code PT1H}, one hour. It must be at least
     * one minute, and at most one day.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which calls {@link SecurityAuthenticator#sendEmailChange(String, String)}; any other only
     * once when the application starts.
     *
     * @return How long an email change link works.
     */
    String emailChangeMaxAge() default "PT1H";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#sendEmailChange(String, String)}, whether another user has the new
     * email or not. The default is {@code When the new email is not in use yet, a link which confirms it is on its way.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailChangeSent}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it sends an email change link.
     */
    String emailChangeSentMessage() default "When the new email is not in use yet, a link which confirms it is on its way.";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#changeEmail(String)} changed the email. The default is
     * {@code Your email is changed.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailChanged}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it changed the email.
     */
    String emailChangedMessage() default "Your email is changed.";

    /**
     * Returns the message which the {@code security} bean shows when {@link SecurityFacade#changeEmail(String)} did not change the email: the link is used or
     * expired, or of another user, or another user got the new email meanwhile. The default is {@code Your email is not changed. Ask for a new link.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailChangeFailed}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when the email is not changed.
     */
    String emailChangeFailedMessage() default "Your email is not changed. Ask for a new link.";

    /**
     * Returns how long the old email can undo an email change, as {@link Duration#parse(CharSequence)} takes it, or {@code 0} for no undo. The default is
     * {@code P7D}, seven days. It must be at least one day, and at most 30 days. {@code 0} is discouraged: a user whose email was changed by a thief can then
     * not take the account back without help of the application.
     * <p>
     * The user cannot change the email again during this time, except back to the old one. Somebody who took over an account could else change the email twice,
     * and take the account back by the undo of the second change. Nobody else gets the old email during this time by
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}, by a login by a provider or by an email change. A change of an email which was
     * not verified has no undo, and the user can change the email again at once.
     * <p>
     * The link in the mail to the old email sets a new password during this whole time, so whoever controls an old mailbox can take over the account: do not
     * choose it longer than needed. A shorter one fails a user who is away for a few days. For NIST SP 800-63B, use {@code P1D}. An application which wants to
     * disallow another email change for a longer time must implement its own check: let {@link SecurityUserStore#updateEmail(SecurityUser, String)} store the
     * time of the change, and check that time before calling {@link SecurityAuthenticator#sendEmailChange(String, String)}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which calls {@link SecurityAuthenticator#sendEmailChange(String, String)},
     * {@link SecurityAuthenticator#changeEmail(String)} or {@link SecurityAuthenticator#isEmailChangeAllowed()}; any other only once when the application
     * starts.
     *
     * @return How long the old email can undo an email change.
     */
    String emailChangeUndoGracePeriod() default "P7D";

    /**
     * Returns the message which the {@code security} bean shows when {@link SecurityFacade#sendEmailChange(String, String)} is refused, because the last email
     * change of the user is within the {@link #emailChangeUndoGracePeriod()}. The default is {@code You changed your email recently. Try again later.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailChangeTooSoon}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when the last email change is too recent.
     */
    String emailChangeTooSoonMessage() default "You changed your email recently. Try again later.";

    /**
     * Returns the path of the page which the link of an email change opens for the old email, relative to the context root, with the token as request parameter
     * {@link #tokenParameter()}. It has no default, and an application with an {@link #emailChangePage()} needs it, unless
     * {@link #emailChangeUndoGracePeriod()} is {@code 0}. The user cannot log in when somebody else changed the email, so the page must be public. It undoes
     * the change by a new password, e.g.:
     *
     * <pre>
     * &lt;h:form&gt;
     *     &lt;input type="hidden" name="token" value="#{param.token}" /&gt;
     *     &lt;h:inputSecret value="#{yourUndoBacking.newPassword}" required="true" /&gt;
     *     &lt;h:commandButton value="Change my email back to #{security.getEmailChangeUndo(param.token)}"
     *         action="#{security.undoEmailChange(param.token, yourUndoBacking.newPassword)}"&gt;
     *         &lt;f:ajax execute="@form" render=":messages" /&gt;
     *     &lt;/h:commandButton&gt;
     * &lt;/h:form&gt;
     * </pre>
     * <p>
     * Its response to a GET request with a token has the same headers as the {@link #magicLinkPage()}. It must be a normalized path which starts with one
     * slash, without fragment.
     * <p>
     * A {@code #{...}} value is evaluated on every use: on every such request, and also by {@link SecurityAuthenticator#sendEmailChange(String, String)} and
     * {@link SecurityAuthenticator#changeEmail(String)}, on the thread which calls it; any other only once when the application starts.
     * <p>
     * It may be a folder with a welcome file, e.g. {@code /undo/}.
     *
     * @return The path of the page which undoes an email change.
     */
    String emailChangeUndoPage() default "";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#undoEmailChange(String, String)} undid an email change. The default
     * is {@code Your old email is restored, and your new password is set.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.emailChangeUndone}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it undid an email change.
     */
    String emailChangeUndoneMessage() default "Your old email is restored, and your new password is set.";

    /**
     * Returns the path of the page which a magic link opens, relative to the context root, with the token as request parameter {@link #tokenParameter()}.
     * Defaults to the {@link #loginPage()}. Unless {@link #magicLinkAutoLogin()}, the page logs in by a button, e.g.:
     *
     * <pre>
     * &lt;h:form&gt;
     *     &lt;input type="hidden" name="token" value="#{param.token}" /&gt;
     *     &lt;h:commandButton value="Login" action="#{security.loginByMagicLink(param.token)}"&gt;
     *         &lt;f:ajax execute="@form" render=":messages" /&gt;
     *     &lt;/h:commandButton&gt;
     * &lt;/h:form&gt;
     * </pre>
     * <p>
     * Its response to a GET request with a token has {@code Referrer-Policy: strict-origin}, so the token does not leak to another site by {@code Referer}, and
     * forbids any page, also of the application, to show it in a frame, by {@code Content-Security-Policy: frame-ancestors 'none'} and
     * {@code X-Frame-Options: DENY}, so the button cannot be clicked through a disguise, and has {@code Cache-Control: no-store}, so no cache keeps the token.
     * It must be a normalized path which starts with one slash, without fragment.
     * <p>
     * A {@code #{...}} value is evaluated on every use: on every such request, and also by {@link SecurityAuthenticator#sendMagicLink(String)}, on the thread
     * which calls it; any other only once when the application starts.
     * <p>
     * It may be a folder with a welcome file, e.g. {@code /magic/}.
     *
     * @return The path of the page which a magic link opens.
     */
    String magicLinkPage() default "";

    /**
     * Returns how long a magic link works, as {@link Duration#parse(CharSequence)} takes it. The default is {@code PT15M}, 15 minutes. It must be at least one
     * minute, and at most one day.
     * <p>
     * A {@code #{...}} value is evaluated on every use, on the thread which calls {@link SecurityAuthenticator#sendMagicLink(String)}; any other only once when
     * the application starts.
     *
     * @return How long a magic link works.
     */
    String magicLinkMaxAge() default "PT15M";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#sendMagicLink(String)}, whether the email is registered or not,
     * unless a rate limit refuses it, see {@link #tooManyAttemptsMessage()}. The default is {@code When the email is registered, a login link is on its way.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.magicLinkSent}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it sends a magic link.
     */
    String magicLinkSentMessage() default "When the email is registered, a login link is on its way.";

    /**
     * Returns whether opening a magic link logs in by itself. It must be {@code true} or {@code false}.
     * <p>
     * When {@code true}, a GET of the {@link #magicLinkPage()} with a valid token logs in as {@link SecurityAuthenticator#loginByMagicLinkAndRedirect(String)}
     * does: a caller who is logged in already is logged out first; the session ID changes, and it redirects. With an invalid token, the page renders, and a
     * caller who is logged in stays logged in, unless the same link is used up at the same time. The page also renders, with the link used up, when
     * {@link SecurityAuthenticator#isMfaSetupRefused()} or {@link SecurityAuthenticator#isEmailNotVerified()}.
     * <p>
     * When {@code false}, the default, the page logs in by a button. {@code true} is discouraged, for two reasons: a mail scanner which follows the link uses
     * up the token before the user does, and one click on a link which an attacker sends, to the account of the attacker, logs the victim in as the attacker
     * (login CSRF). Do not give the session cookie {@code SameSite=Strict} when {@code true}: after a click on another site, such as webmail, the browser
     * leaves the cookie out of the redirect, so the user looks logged out while the link is used up.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return Whether opening a magic link logs in by itself.
     * @implNote This is a string instead of a boolean, so that it can hold an expression.
     */
    String magicLinkAutoLogin() default "false";

    /**
     * Returns the OAuth 2.0 providers by which a user can log in, see {@link SecurityOAuthProvider} and {@link SecurityAuthenticator#loginByProvider(String)}.
     * The default is none. With any, the application must have a {@link #baseURL()}, which their redirect URIs start with, and a CDI bean of
     * {@link SecurityExternalLoginStore}; else the deployment fails.
     * <p>
     * The session cookie may not have {@code SameSite=Strict}: the browser then leaves it out when the provider sends the user back, and every login fails.
     *
     * @return The OAuth 2.0 providers by which a user can log in.
     */
    SecurityOAuthProvider[] oauthProviders() default {};

    /**
     * Returns the path to which an OAuth 2.0 provider sends the user back, relative to the context root, in which {@code {name}} stands for
     * {@link SecurityOAuthProvider#name()}. The default is {@code /oauth/{name}}. Register the {@link #baseURL()} with this path as the redirect URI at each
     * provider, e.g. {@code https://example.com/oauth/google}. OmniSecurity handles the path itself: the application needs no page there, and must keep it out
     * of its security constraints.
     * <p>
     * It may hold {@code ${...}}, but no {@code #{...}}: the path must be the same in the authorization request, in the token request (RFC 6749, section 4.1.3)
     * and at the provider, so it cannot follow the request.
     * <p>
     * It must start with one slash, contain {@code {name}}, and consist of letters, digits, {@code -}, {@code .}, {@code _} and {@code ~} between its slashes;
     * anything else fails the deployment. With {@code {name}}, each provider has a path of its own, so that the answer of one provider cannot pass for that of
     * another.
     *
     * @return The path to which an OAuth 2.0 provider sends the user back.
     */
    String oauthCallbackPath() default "/oauth/{name}";

    /**
     * Returns the page which asks the logged-in user whether to link a login by a provider, see {@link SecurityAuthenticator#getProviderLink()}, relative to
     * the context root. The redirect after login goes to it when a login waits for that. The default, empty, is the {@link #loginPage()}, which then does that
     * itself.
     * <p>
     * When not empty, it must start with one slash.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The page which asks whether to link a login by a provider.
     */
    String providerLinkPage() default "";

    /**
     * Returns the message which the {@code security} bean shows when a login by a provider is linked to no user. The default is
     * {@code This login is not linked to an account yet. If you have an account, log in the way you usually do, and you can link it.} When evaluating it fails,
     * the default is shown, and a warning is logged the first time. It may not tell whether a user has the email of the login.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.providerNotLinked}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when a login by a provider is linked to no user.
     */
    String providerNotLinkedMessage() default "This login is not linked to an account yet. If you have an account, log in the way you usually do, and you can link it.";

    /**
     * Returns the message which the {@code security} bean shows when a login by a provider is linked to the logged-in user. The default is {@code The login is
     * linked to your account.} When evaluating it fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.providerLinked}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when a login by a provider is linked.
     */
    String providerLinkedMessage() default "The login is linked to your account.";

    /**
     * Returns the message which the {@code security} bean shows when a login by a provider cannot be linked to the logged-in user. The default is {@code The
     * login could not be linked to your account.} When evaluating it fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.providerLinkFailed}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when a login by a provider cannot be linked.
     */
    String providerLinkFailedMessage() default "The login could not be linked to your account.";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#unlinkProvider(String)}. The default is
     * {@code The login is no longer linked to your account.} When evaluating it fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.providerUnlinked}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after it unlinks a provider.
     */
    String providerUnlinkedMessage() default "The login is no longer linked to your account.";

    /**
     * Returns the page for the second step of a login, relative to the context root: it asks for the code when {@link SecurityFacade#isMfaPending()}, and
     * offers the setup of MFA when {@link SecurityFacade#isMfaSetupPending()}. The default, empty, is the {@link #loginPage()}, which then does that itself.
     * <p>
     * When not empty, it must start with one slash.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The page for the second step of a login.
     */
    String mfaPage() default "";

    /**
     * Returns how long a login waits for its second step, as {@link Duration#parse(CharSequence)} takes it, from 1 minute to 1 hour. The default is
     * {@code PT10M}, 10 minutes. After that, the user starts again by password, link or provider.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return How long a login waits for its second step.
     */
    String mfaMaxAge() default "PT10M";

    /**
     * Returns how many codes a user may try, in the format of {@link #clientRateLimit()}, or {@code 0} for no limit. The default is {@code 5/PT15M}, 5 per 15
     * minutes. It counts per user, the valid codes included, at login and by {@link SecurityAuthenticator#sendEmailChange(String, String, String)},
     * {@link SecurityAuthenticator#enableMfa(String, String)}, {@link SecurityAuthenticator#disableMfa(String)} and
     * {@link SecurityAuthenticator#replaceRecoveryCodes(String)}. A refused attempt is not checked.
     * <p>
     * Each guess of a code of 6 digits has a chance of 3 in a million, as three codes are valid at a time. By default, someone who knows the password can try
     * 480 a day: a chance of about 0.14 percent a day. {@code 0} is discouraged: a script can then guess a code. The limit slows guessing down; it does not
     * stop it after a number of failures: see {@link #maxLoginFailures()} for that. Whoever knows the password can use it up, and so keep the user out: a
     * password reset ends that.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return How many codes a user may try.
     */
    String mfaRateLimit() default "5/PT15M";

    /**
     * Returns the message which the {@code security} bean shows when a code is refused, unless a rate limit refuses it, see {@link #tooManyAttemptsMessage()}.
     * The default is {@code The code is wrong or expired.}
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.mfaFailed}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when a code is refused.
     */
    String mfaFailedMessage() default "The code is wrong or expired.";

    /**
     * Returns the message which the {@code security} bean shows after {@link SecurityFacade#disableMfa(String)} turned MFA off. The default is
     * {@code Two-factor authentication is turned off.} When evaluating it fails, the default is shown, and a warning is logged the first time.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.mfaDisabled}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows after MFA is turned off.
     */
    String mfaDisabledMessage() default "Two-factor authentication is turned off.";

    /**
     * Returns the message which the {@code security} bean shows when a login by password, magic link or provider fails only because the user must have MFA, has
     * none, and may not set it up at login, see {@link SecurityUser#isMfaSetupAllowedAtLogin()}. The default is
     * {@code You cannot log in this way. Use your other way to log in, such as a passkey.} It shows only when the password, magic link or login by a provider
     * is valid, so it tells nothing to a caller who does not know the password. Name the check of the application in it. With {@link #magicLinkAutoLogin()},
     * the bean shows no message when the link is opened: let the page show a hint when {@link SecurityFacade#isMfaSetupRefused()}. Neither does it after
     * {@link SecurityFacade#resetPassword(String, String)} or {@link SecurityFacade#verifyEmail(String)}: the login page then shows only that the password is
     * reset or the email is verified.
     * <p>
     * For example, in Faces name a resource bundle of {@code faces-config.xml}: {@code #{i18n.mfaSetupRefused}}.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The message which the {@code security} bean shows when the user may not set up MFA at login.
     */
    String mfaSetupRefusedMessage() default "You cannot log in this way. Use your other way to log in, such as a passkey.";

    /**
     * Returns the key which encrypts the TOTP (time-based one-time password) secrets of MFA before the {@link SecurityUserStore} gets them: 32 random bytes as
     * Base64, e.g. of {@code openssl rand -base64 32}. MFA needs it: without it, the default, setting up MFA and checking a code of an authenticator app throw
     * an {@link IllegalStateException}. Keep it out of the database and the source code, e.g. by <code>${config:totp.key}</code> or a bean. With another key,
     * the stored secrets cannot be decrypted any more, and only recovery codes work.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     * <p>
     * A {@code ${...}} is strongly recommended. Use {@code #{...}} only for application scoped configuration which differs per tenant: it is evaluated whenever
     * a secret is encrypted or decrypted, and a user must always get the same key.
     *
     * @return The key which encrypts the secrets of MFA.
     */
    String totpSecretKey() default "";

    /**
     * Returns the name of the application which an authenticator app shows with its codes. The default, empty, is the host of {@link #baseURL()}, else the one
     * of the request.
     * <p>
     * A {@code #{...}} value is evaluated on every use, any other only once when the application starts.
     *
     * @return The name of the application which an authenticator app shows with its codes.
     */
    String totpIssuer() default "";

}
