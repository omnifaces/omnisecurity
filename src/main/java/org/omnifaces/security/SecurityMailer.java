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
import java.util.Optional;

/**
 * Mails a user. Must be a CDI bean, when the application lets OmniSecurity sign up users by
 * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}, or send magic links by {@link SecurityAuthenticator#sendMagicLink(String)},
 * verification links by {@link SecurityAuthenticator#sendEmailVerification(String)}, password reset links by
 * {@link SecurityAuthenticator#sendPasswordReset(String)}, email change links by {@link SecurityAuthenticator#sendEmailChange(String, String)}, or account
 * deletion links by {@link SecurityAuthenticator#sendAccountDeletion(String)}. When there is one, it also mails a notice of each {@link SecurityLoginChange}.
 * OmniSecurity calls it in the background, on the default {@code ManagedExecutorService}, so the response time of the request does not tell whether an email is
 * registered. When it throws, OmniSecurity logs a warning, and the request does not notice. Only {@link #sendEmailChangeNotice(SecurityUser, String, Optional)}
 * is called on the thread of the request, and stops the email change when it throws. The rest runs without request scope, so it must not need a
 * {@code @RequestScoped} bean; make it e.g. {@code @ApplicationScoped}.
 * <p>
 * An example implementation:
 *
 * <pre>
 * &#64;ApplicationScoped
 * public class YourMailer implements SecurityMailer&lt;YourUser&gt; {
 *
 *     &#64;Inject
 *     private YourMailService mailService; // Of your application.
 *
 *     &#64;Override
 *     public void sendEmailVerification(YourUser user, URI link) {
 *         mailService.send(user.getEmail(), "Verify your email", link.toString());
 *     }
 *
 *     &#64;Override
 *     public void sendPasswordReset(YourUser user, URI link) {
 *         mailService.send(user.getEmail(), "Reset your password", link.toString());
 *     }
 *
 *     &#64;Override
 *     public void sendLoginChangeNotice(YourUser user, SecurityLoginChange change) {
 *         var what = switch (change) {
 *             case PASSWORD_CHANGED, PASSWORD_RESET -&gt; "Your password is changed.";
 *             case MFA_ENABLED -&gt; "Two-factor authentication is turned on.";
 *             case MFA_DISABLED -&gt; "Two-factor authentication is turned off.";
 *             case RECOVERY_CODES_REPLACED -&gt; "Your recovery codes are replaced.";
 *             case PROVIDER_LINKED -&gt; "A login by another website is linked to your account.";
 *             case PROVIDER_UNLINKED -&gt; "A login by another website is no longer linked to your account.";
 *         };
 *         mailService.send(user.getEmail(), "Your login is changed", what + " Was this not you? Contact us.");
 *     }
 *
 *     // Only for sendMagicLink.
 *
 *     &#64;Override
 *     public void sendMagicLink(YourUser user, URI link) {
 *         mailService.send(user.getEmail(), "Your login link", link.toString());
 *     }
 *
 *     // Only for sendEmailChange.
 *
 *     &#64;Override
 *     public void sendEmailChange(YourUser user, String newEmail, URI link) {
 *         mailService.send(newEmail, "Confirm your new email", link.toString());
 *     }
 *
 *     &#64;Override
 *     public void sendEmailChangeNotice(YourUser user, String oldEmail, Optional&lt;URI&gt; undoLink) {
 *         var advice = undoLink.map(link -&gt; "Undo it: " + link + " If the login then asks for a code, contact us.").orElse("Contact us.");
 *         mailService.send(oldEmail, "Your email is changed", "Was this not you? " + advice);
 *     }
 *
 *     &#64;Override
 *     public void sendEmailChangeUndoNotice(YourUser user, String undoneEmail) {
 *         mailService.send(undoneEmail, "Your email change is undone", "Your account has its old email again.");
 *     }
 *
 *     // Only for sendAccountDeletion.
 *
 *     &#64;Override
 *     public void sendAccountDeletion(YourUser user, URI link) {
 *         var advice = user.getPasswordHash() == null ? "Contact us." : "Change your password.";
 *         mailService.send(user.getEmail(), "Confirm the deletion of your account", link + " Was this not you? " + advice);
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
     * Mails a notice to the given user that the given change was made in how the user logs in, so that the user knows of a change by somebody else.
     * OmniSecurity calls it after the change is stored, in the background: when it throws, the change stays. It is not called for a change which the
     * application itself makes in its {@link SecurityUserStore} or {@link SecurityExternalLoginStore}, nor for a change of the email or the undo of that, which
     * have a notice of their own. Do not mail a link which logs in or changes anything: whoever made the change may read the mail too.
     *
     * @param user The user, whose {@link SecurityUser#getEmail()} the notice is for. Its other properties can be from before the change.
     * @param change What changed.
     */
    void sendLoginChangeNotice(U user, SecurityLoginChange change);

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
     * {@link #sendEmailChangeNotice(SecurityUser, String, Optional)}.
     *
     * @param user The user, who still has the current email.
     * @param newEmail The new email, which the link is for.
     * @param link The absolute email change link, which changes the email once, within {@link SecurityConfig#emailChangeMaxAge()}, when the user is logged in.
     */
    default void sendEmailChange(U user, String newEmail, URI link) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendEmailChange so that we can send email change link.");
    }

    /**
     * Mails a notice to the given old email that the email of the given user changes, with the given link which undoes the change, if any. OmniSecurity calls
     * it right before it stores the new email, on the thread which calls {@link SecurityAuthenticator#changeEmail(String)}, and not in the background: when it
     * throws, the email does not change. So when the application queues its mails, a mail which is lost there leaves the user without notice and undo. The
     * change can still fail after the notice, e.g. when another user gets the new email at that moment. Let the text tell whom to contact when the login asks
     * for a code after the undo: whoever changed the email may have turned MFA on. The default throws {@link UnsupportedOperationException}: an application
     * which uses {@link SecurityAuthenticator#sendEmailChange(String, String)} must override it, and also
     * {@link #sendEmailChangeUndoNotice(SecurityUser, String)}, unless {@link SecurityConfig#emailChangeUndoGracePeriod()} is {@code 0}.
     *
     * @param user The user.
     * @param oldEmail The old email, which the notice is for.
     * @param undoLink The absolute link, which sets a new password and restores the old email once, within {@link SecurityConfig#emailChangeUndoGracePeriod()};
     * or empty when the change cannot be undone: when that period is {@code 0}, when the old email was never verified, and when the user changes back to an
     * earlier email.
     */
    default void sendEmailChangeNotice(U user, String oldEmail, Optional<URI> undoLink) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendEmailChangeNotice so that we can send email change notice.");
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

    /**
     * Mails the given account deletion link to the given user. Whoever asked for it has the session of the user, and knows the password when the user has one.
     * So let the text tell what to do when that was not the user: change the password, or contact the application when there is none. The default throws
     * {@link UnsupportedOperationException}: an application which uses {@link SecurityAuthenticator#sendAccountDeletion(String, String)} must override it.
     *
     * @param user The user.
     * @param link The absolute account deletion link, which deletes the account once, within {@link SecurityConfig#accountDeletionMaxAge()}, when the user is
     * logged in.
     */
    default void sendAccountDeletion(U user, URI link) {
        throw new UnsupportedOperationException("Please implement SecurityMailer#sendAccountDeletion so that we can send account deletion link.");
    }

}
