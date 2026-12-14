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
import jakarta.servlet.http.HttpServletResponse;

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
 * {@link SecurityAuthenticator#consumeContinueURL(HttpServletRequest)}, while it is created or while its property is read.</li>
 * <li>{@code #{bean.property}}: EL. Within a Faces request, Faces evaluates it, so it can name a resource bundle of {@code faces-config.xml} and follow the
 * locale of the view, e.g. {@code #{i18n.loginFailed}}. Elsewhere, it can name the CDI beans of the application, and {@code request}. The expression ends at
 * its first <code>}</code>.</li>
 * </ul>
 * A {@code ${...}} expression is resolved once, at the latest when the application starts, so a missing value fails the deployment. Its value is cached, and
 * never scanned for expressions. A {@code #{...}} expression is evaluated on every use, so it can follow the request.
 * <p>
 * Without this annotation, the defaults of its attributes apply.
 */
@Documented
@Stereotype
@Retention(RUNTIME)
@Target(TYPE)
public @interface SecurityConfig {

    /**
     * Returns the EL name of the bean with the login, logout and current user, see {@link SecurityFacade}. CDI needs it before any bean exists, so it may hold
     * {@code ${config:...}}, {@code ${env:...}} and {@code ${sys:...}}, but no EL: neither {@code ${...}} nor {@code #{...}}. CDI can only find this annotation
     * because it is a stereotype: it makes the annotated class a bean.
     *
     * @return The EL name of the {@code security} bean.
     */
    String beanName() default "security";

    /**
     * Returns the path of the login page, relative to the context root. OmniSecurity redirects to it when a browser navigates without login to a resource which
     * needs login: by {@code Sec-Fetch-Mode: navigate}, else by {@code Accept: text/html}. Any other such request, such as a script, a subresource, a Jakarta
     * REST client or {@code curl}, gets status 401 instead. When the navigation was a GET request for a page, so not for a frame, the {@code security} bean and
     * {@link SecurityAuthenticator#loginAndContinue} redirect back to it after login; elsewhere,
     * {@link SecurityAuthenticator#consumeContinueURL(HttpServletRequest)} returns it. A Faces ajax request gets a partial response which redirects to the
     * login page, and returns to its page, by {@code Referer}, after login. {@link HttpServletRequest#authenticate} without login asks for login the same way;
     * when it returns {@code false}, the response is written already, so a Faces action must then call {@code FacesContext#responseComplete()}.
     *
     * @return The path of the login page.
     */
    String loginPage() default "/login.xhtml";

    /**
     * Returns the path to redirect to after login, relative to the context root, when no page which needs login was requested before. It is evaluated after the
     * login, so a {@code #{...}} expression can depend on the logged-in caller, e.g.:
     *
     * <pre>
     * landingPage = "#{request.isUserInRole('ADMIN') ? '/admin/' : '/user/'}"
     * </pre>
     * <p>
     * Declare the role, by {@code <security-role>} in {@code web.xml} or by {@code @DeclareRoles}.
     *
     * @return The path to redirect to after login.
     */
    String landingPage() default "/";

    /**
     * Returns the path to redirect to after logout by the {@code security} bean or by {@link SecurityAuthenticator#logoutAndContinue}, relative to the context
     * root.
     *
     * @return The path to redirect to after logout.
     */
    String logoutPage() default "/";

    /**
     * Returns the message which the {@code security} bean shows when login fails. When evaluating it fails, the default is shown, and a warning is logged the
     * first time.
     *
     * @return The message which the {@code security} bean shows when login fails.
     */
    String loginFailedMessage() default "Login failed.";

    /**
     * Returns how long a login with remember me lasts, as {@link Duration#parse(CharSequence)} takes it: in days, hours, minutes and seconds, without months or
     * years, e.g. {@code P30D} for 30 days. It must be at least one second, and at most {@link Integer#MAX_VALUE} seconds, as a cookie takes it. A value
     * without {@code #{...}} is checked when the application starts. A login with remember me, e.g. by
     * {@link SecurityAuthenticator#login(HttpServletRequest, HttpServletResponse, String, String, boolean)}, stores a token by the {@link SecurityTokenStore}
     * of the application, and sets it as cookie. When the session expired, the cookie logs in again. Logout deletes the token and the cookie.
     * <p>
     * OmniSecurity does this by {@code jakarta.security.enterprise.authentication.mechanism.http.RememberMe} of Jakarta Security. Its cookie is
     * {@code JREMEMBERMEID}, {@code HttpOnly}, and {@code Secure} on a secure request, as {@code HttpServletRequest#isSecure()} tells. Behind a proxy which
     * terminates TLS, configure the server to take the forwarded protocol, else the cookie goes out without {@code Secure}. Jakarta Security offers no
     * {@code SameSite} for it, so the default of the browser applies. OmniSecurity provides the {@code RememberMeIdentityStore} for it: an application with its
     * own fails to start.
     *
     * @return How long a login with remember me lasts.
     */
    String rememberMeMaxAge() default "P30D";

    /**
     * Returns the iterations of the PBKDF2 hashes which OmniSecurity makes, when the application has no {@link SecurityPasswordHasher}. The default follows
     * OWASP for PBKDF2 with HMAC-SHA256. A stored hash with fewer iterations is replaced on the next successful login.
     *
     * @return The iterations of the PBKDF2 hashes.
     */
    int passwordHashIterations() default 600_000;

}
