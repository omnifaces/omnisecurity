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

import static java.lang.annotation.RetentionPolicy.RUNTIME;

import java.lang.annotation.Documented;
import java.lang.annotation.Retention;
import java.lang.annotation.Target;

/**
 * Configures the messages which tell the user how an action ended, as {@link SecurityConfig#messages()}, e.g.:
 *
 * <pre>
 * &#64;SecurityConfig(messages = &#64;SecurityMessages(loginFailed = "#{i18n.loginFailed}", wrongPassword = "#{i18n.wrongPassword}"))
 * </pre>
 * <p>
 * The {@code security} bean shows them on a Faces page. Elsewhere, {@link SecurityAuthenticator#getLastMessage()} returns the one of the last action.
 * <p>
 * Every message may hold the expressions of {@link SecurityConfig}. A {@code #{...}} value is evaluated on every use, any other only once when the application
 * starts. Within a Faces request, a {@code #{...}} expression can name a resource bundle of {@code faces-config.xml}, as above; elsewhere, let it name a CDI
 * bean. When evaluating a {@code #{...}} value fails, the default of the message is shown, and a warning is logged the first time for that value.
 */
@Documented
@Retention(RUNTIME)
@Target({})
public @interface SecurityMessages {

    /**
     * Returns the message when login fails.
     *
     * @return The message when login fails.
     */
    String loginFailed() default "Login failed.";

    /**
     * Returns the message when a rate limit refuses an attempt: a login, a password change, a code, the sending of a link or the use of a link, see
     * {@link SecurityConfig#clientRateLimit()}, {@link SecurityConfig#loginRateLimit()}, {@link SecurityConfig#mfaRateLimit()} and
     * {@link SecurityConfig#linkRateLimit()}. It tells nothing about whether an email is registered: unknown emails count as well.
     *
     * @return The message when a rate limit refuses an attempt.
     */
    String tooManyAttempts() default "Too many attempts. Try again later.";

    /**
     * Returns the message after {@link SecurityFacade#changePassword(String, String)} changed the password.
     *
     * @return The message after the password is changed.
     */
    String passwordChanged() default "Your password is changed.";

    /**
     * Returns the message when {@link SecurityFacade#changePassword(String, String)} or another method which asks for the current password, such as
     * {@link SecurityFacade#sendEmailChange(String, String)} or {@link SecurityFacade#sendAccountDeletion(String, String)}, failed, because that password is
     * wrong.
     *
     * @return The message when the current password is wrong.
     */
    String wrongPassword() default "The current password is wrong.";

    /**
     * Returns the message after {@link SecurityFacade#forgetRememberMe()}.
     *
     * @return The message after every remember me is forgotten.
     */
    String rememberMeForgotten() default "All your devices are forgotten.";

    /**
     * Returns the message after {@link SecurityFacade#sendEmailVerification(String)}, whether the email is registered and not verified yet or not, unless a
     * rate limit refuses it, see {@link #tooManyAttempts()}.
     *
     * @return The message after an email verification link is asked.
     */
    String emailVerificationSent() default "When the email is registered and not verified yet, a verification link is on its way.";

    /**
     * Returns the message after {@link SecurityFacade#verifyEmail(String)} verified the email.
     *
     * @return The message after the email is verified.
     */
    String emailVerified() default "Your email is verified.";

    /**
     * Returns the message when a password login fails because the email is not verified, see {@link SecurityConfig#emailVerificationRequired()}, or when a
     * login fails because the user must set up MFA, which needs a verified email. It shows only when the password matches, or the magic link is valid, so it
     * tells nothing to another caller. It also shows after a login by a provider which did not verify the email, when the application has no
     * {@link SecurityMailer}, whether the email is registered or not.
     *
     * @return The message when the email is not verified.
     */
    String emailNotVerified() default "Your email is not verified yet. Open the link in the verification mail.";

    /**
     * Returns the message after {@link SecurityFacade#sendPasswordReset(String)}, whether the email is registered or not, unless a rate limit refuses it, see
     * {@link #tooManyAttempts()}.
     *
     * @return The message after a password reset link is asked.
     */
    String passwordResetSent() default "When the email is registered, a password reset link is on its way.";

    /**
     * Returns the message after {@link SecurityFacade#resetPassword(String, String)} set the new password.
     *
     * @return The message after the new password is set.
     */
    String passwordReset() default "Your password is reset.";

    /**
     * Returns the message after {@link SecurityFacade#sendEmailChange(String, String)}, whether another user has the new email or not.
     *
     * @return The message after an email change link is asked.
     */
    String emailChangeSent() default "When the new email is not in use yet, a link which confirms it is on its way.";

    /**
     * Returns the message after {@link SecurityFacade#changeEmail(String)} changed the email.
     *
     * @return The message after the email is changed.
     */
    String emailChanged() default "Your email is changed.";

    /**
     * Returns the message when {@link SecurityFacade#changeEmail(String)} did not change the email: the link is used or expired, or of another user, or another
     * user got the new email meanwhile.
     *
     * @return The message when the email is not changed.
     */
    String emailChangeFailed() default "Your email is not changed. Ask for a new link.";

    /**
     * Returns the message when {@link SecurityFacade#sendEmailChange(String, String)} or {@link SecurityFacade#sendAccountDeletion(String, String)} is refused,
     * because the last email change of the user is within the {@link SecurityConfig#emailChangeUndoGracePeriod()}.
     *
     * @return The message when the last email change is too recent.
     */
    String emailChangeTooSoon() default "You changed your email recently. Try again later.";

    /**
     * Returns the message after {@link SecurityFacade#undoEmailChange(String, String)} undid an email change.
     *
     * @return The message after an email change is undone.
     */
    String emailChangeUndone() default "Your old email is restored, and your new password is set.";

    /**
     * Returns the message after {@link SecurityFacade#sendMagicLink(String)}, whether the email is registered or not, unless a rate limit refuses it, see
     * {@link #tooManyAttempts()}.
     *
     * @return The message after a magic link is asked.
     */
    String magicLinkSent() default "When the email is registered, a login link is on its way.";

    /**
     * Returns the message after {@link SecurityFacade#sendAccountDeletion(String, String)}.
     *
     * @return The message after an account deletion link is asked.
     */
    String accountDeletionSent() default "A link which confirms the deletion of your account is on its way.";

    /**
     * Returns the message after {@link SecurityFacade#deleteAccount(String)} deleted the account.
     *
     * @return The message after the account is deleted.
     */
    String accountDeleted() default "Your account is deleted.";

    /**
     * Returns the message when {@link SecurityFacade#deleteAccount(String)} did not delete the account: the link is used or expired, or of another user.
     *
     * @return The message when the account is not deleted.
     */
    String accountDeletionFailed() default "Your account is not deleted. Ask for a new link.";

    /**
     * Returns the message when a login by a provider is linked to no user. It may not tell whether a user has the email of the login.
     *
     * @return The message when a login by a provider is linked to no user.
     */
    String providerNotLinked() default "This login is not linked to an account yet. If you have an account, log in the way you usually do, and you can link it.";

    /**
     * Returns the message when a login by a provider is linked to the logged-in user.
     *
     * @return The message when a login by a provider is linked.
     */
    String providerLinked() default "The login is linked to your account.";

    /**
     * Returns the message when a login by a provider cannot be linked to the logged-in user.
     *
     * @return The message when a login by a provider cannot be linked.
     */
    String providerLinkFailed() default "The login could not be linked to your account.";

    /**
     * Returns the message after {@link SecurityFacade#unlinkProvider(String)}.
     *
     * @return The message after a provider is unlinked.
     */
    String providerUnlinked() default "The login is no longer linked to your account.";

    /**
     * Returns the message when a code is refused, unless a rate limit refuses it, see {@link #tooManyAttempts()}.
     *
     * @return The message when a code is refused.
     */
    String mfaFailed() default "The code is wrong or expired.";

    /**
     * Returns the message after {@link SecurityFacade#disableMfa(String)} turned MFA off.
     *
     * @return The message after MFA is turned off.
     */
    String mfaDisabled() default "Two-factor authentication is turned off.";

    /**
     * Returns the message when a login by password, magic link or provider fails only because the user must have MFA, has none, and may not set it up at login,
     * see {@link SecurityUser#isMfaSetupAllowedAtLogin()}. It shows only when the password, magic link or login by a provider is valid, so it tells nothing to
     * a caller who does not know the password. Name the check of the application in it. With {@link SecurityConfig#magicLinkAutoLogin()}, the {@code security}
     * bean shows no message when the link is opened: let the page show a hint when {@link SecurityFacade#isMfaSetupRefused()}. Neither does it after
     * {@link SecurityFacade#resetPassword(String, String)} or {@link SecurityFacade#verifyEmail(String)}: the login page then shows only that the password is
     * reset or the email is verified.
     *
     * @return The message when the user may not set up MFA at login.
     */
    String mfaSetupRefused() default "You cannot log in this way. Use your other way to log in, such as a passkey.";

}
