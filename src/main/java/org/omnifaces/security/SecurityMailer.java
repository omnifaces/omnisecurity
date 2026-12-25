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

import java.net.URI;

/**
 * Mails a user. Must be a CDI bean, when the application lets OmniSecurity sign up users by
 * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}, or send magic links by {@link SecurityAuthenticator#sendMagicLink(String)},
 * verification links by {@link SecurityAuthenticator#sendEmailVerification(String)}, or password reset links by
 * {@link SecurityAuthenticator#sendPasswordReset(String)}. OmniSecurity calls it in the background, on the default {@code ManagedExecutorService}, so the
 * response time of the request does not tell whether an email is registered. When it throws, OmniSecurity logs a warning, and the request does not notice. It
 * runs without request scope, so it must not need a {@code @RequestScoped} bean; make it e.g. {@code @ApplicationScoped}.
 * <p>
 * An example implementation:
 *
 * <pre>
 * &#64;ApplicationScoped
 * public class YourMailer implements SecurityMailer&lt;User&gt; {
 *
 *     &#64;Inject
 *     private YourMailService mailService; // Of your application.
 *
 *     &#64;Override
 *     public void sendEmailVerification(User user, URI link) {
 *         mailService.send(user.getEmail(), "Verify your email", link.toString());
 *     }
 *
 *     &#64;Override
 *     public void sendPasswordReset(User user, URI link) {
 *         mailService.send(user.getEmail(), "Reset your password", link.toString());
 *     }
 *
 *     &#64;Override
 *     public void sendMagicLink(User user, URI link) {
 *         mailService.send(user.getEmail(), "Your login link", link.toString());
 *     }
 *
 * }
 * </pre>
 *
 * @param <U> The user type.
 */
public interface SecurityMailer<U extends SecurityUser> {

    /**
     * Mails the given email verification link to the given user.
     *
     * @param user The user, whose {@link SecurityUser#getEmail()} the link is for.
     * @param link The absolute email verification link, which verifies the email once, within {@link SecurityConfig#emailVerificationMaxAge()}.
     */
    void sendEmailVerification(U user, URI link);

    /**
     * Mails the given password reset link to the given user.
     *
     * @param user The user, whose {@link SecurityUser#getEmail()} the link is for.
     * @param link The absolute password reset link, which lets the user set a new password once, within {@link SecurityConfig#passwordResetMaxAge()}.
     */
    void sendPasswordReset(U user, URI link);

    /**
     * Mails the given magic link to the given user.
     *
     * @param user The user, whose {@link SecurityUser#getEmail()} the link is for.
     * @param link The absolute magic link, which logs the user in once, within {@link SecurityConfig#magicLinkMaxAge()}.
     */
    void sendMagicLink(U user, URI link);

}
