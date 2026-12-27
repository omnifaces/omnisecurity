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
 * verification links by {@link SecurityAuthenticator#sendEmailVerification(String)}, password reset links by
 * {@link SecurityAuthenticator#sendPasswordReset(String)}, or email change links by {@link SecurityAuthenticator#sendEmailChange(String, String)}. OmniSecurity
 * calls it in the background, on the default {@code ManagedExecutorService}, so the response time of the request does not tell whether an email is registered.
 * When it throws, OmniSecurity logs a warning, and the request does not notice. Only {@link #sendEmailChangeUndo(SecurityUser, String, URI)} is called on the
 * thread of the request, and stops the email change when it throws. The rest runs without request scope, so it must not need a {@code @RequestScoped} bean;
 * make it e.g. {@code @ApplicationScoped}.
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
 *     // Only for sendMagicLink.
 *
 *     &#64;Override
 *     public void sendMagicLink(User user, URI link) {
 *         mailService.send(user.getEmail(), "Your login link", link.toString());
 *     }
 *
 *     // Only for sendEmailChange.
 *
 *     &#64;Override
 *     public void sendEmailChange(User user, String newEmail, URI link) {
 *         mailService.send(newEmail, "Confirm your new email", link.toString());
 *     }
 *
 *     &#64;Override
 *     public void sendEmailChangeNotice(User user, String newEmail) {
 *         mailService.send(user.getEmail(), "Your email is about to change", "Was this not you? Reset your password.");
 *     }
 *
 *     &#64;Override
 *     public void sendEmailChangeUndo(User user, String oldEmail, URI link) {
 *         mailService.send(oldEmail, "Your email is changed", "Was this not you? Undo it: " + link + " If the login then asks for a code, contact us.");
 *     }
 *
 *     &#64;Override
 *     public void sendEmailChangeUndoNotice(User user, String undoneEmail) {
 *         mailService.send(undoneEmail, "Your email change is undone", "Your account has its old email again.");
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
     * Mails the given magic link to the given user. The default throws {@link UnsupportedOperationException}: an application which uses
     * {@link SecurityAuthenticator#sendMagicLink(String)} must override it.
     *
     * @param user The user, whose {@link SecurityUser#getEmail()} the link is for.
     * @param link The absolute magic link, which logs the user in once, within {@link SecurityConfig#magicLinkMaxAge()}.
     */
    default void sendMagicLink(U user, URI link) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendMagicLink so that we can send magic link.");
    }

    /**
     * Mails the given email change link to the given new email, and not to the {@link SecurityUser#getEmail()} of the given user. The default throws
     * {@link UnsupportedOperationException}: an application which uses {@link SecurityAuthenticator#sendEmailChange(String, String)} must override it and
     * {@link #sendEmailChangeNotice(SecurityUser, String)}.
     *
     * @param user The user, who still has the current email.
     * @param newEmail The new email, which the link is for.
     * @param link The absolute email change link, which changes the email once, within {@link SecurityConfig#emailChangeMaxAge()}, when the user is logged in.
     */
    default void sendEmailChange(U user, String newEmail, URI link) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendEmailChange so that we can send email change link.");
    }

    /**
     * Mails a notice to the current {@link SecurityUser#getEmail()} of the given user, that a change of the email is asked, so that the user can stop a change
     * by somebody else: a password reset ends the link. OmniSecurity calls it before {@link #sendEmailChange(SecurityUser, String, URI)}; when it throws, no
     * link goes out. It also calls it when no link goes out, because another user has the new email, or the password or email of the user changed meanwhile, so
     * let the text not promise that the change follows. The default throws {@link UnsupportedOperationException}.
     *
     * @param user The user, whose {@link SecurityUser#getEmail()} the notice is for.
     * @param newEmail The new email.
     */
    default void sendEmailChangeNotice(U user, String newEmail) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendEmailChangeNotice so that we can send email change notice.");
    }

    /**
     * Mails the given link, which undoes an email change, to the given old email. OmniSecurity calls it right before it stores the new email, on the thread
     * which calls {@link SecurityAuthenticator#changeEmail(String)}, and not in the background: when it throws, the email does not change. So when the
     * application queues its mails, a mail which is lost there leaves the user without undo. Let the text tell whom to contact when the login asks for a code
     * after the undo: whoever changed the email may have turned MFA on. The default throws {@link UnsupportedOperationException}: an application which uses
     * {@link SecurityAuthenticator#sendEmailChange(String, String)} must override it and {@link #sendEmailChangeUndoNotice(SecurityUser, String)}, unless
     * {@link SecurityConfig#emailChangeUndoGracePeriod()} is {@code 0}.
     *
     * @param user The user.
     * @param oldEmail The old email, which the link is for.
     * @param link The absolute link, which sets a new password and restores the old email once, within {@link SecurityConfig#emailChangeUndoGracePeriod()}.
     */
    default void sendEmailChangeUndo(U user, String oldEmail, URI link) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendEmailChangeUndo so that we can send link which undoes email change.");
    }

    /**
     * Mails a notice to the given email, which the given user had until {@link SecurityAuthenticator#undoEmailChange(String, String)} undid the change to it,
     * so that the user knows it when somebody else controls the old email. The default throws {@link UnsupportedOperationException}.
     *
     * @param user The user.
     * @param undoneEmail The email which the user no longer has, and which the notice is for.
     */
    default void sendEmailChangeUndoNotice(U user, String undoneEmail) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendEmailChangeUndoNotice so that we can send notice of undone email change.");
    }

}
