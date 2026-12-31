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

import java.net.URI;
import java.time.Duration;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;

import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * A kind of link with a one-time token, which OmniSecurity mails: its token type, the attributes of its page, max age and login, and how it is mailed.
 */
public enum LinkKind {

    /** An email verification link, which verifies the email, and therefore goes only to a user whose email is not verified yet. */
    EMAIL_VERIFICATION(
        SecurityTokenType.EMAIL_VERIFICATION, false, "emailVerificationPage", "emailVerificationMaxAge", "emailVerificationAutoLogin", Duration.ofMinutes(1),
        Duration.ofDays(7)
    ) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return !user.isEmailVerified();
        }

        @Override
        boolean onVerify(Use use, SecurityToken<SecurityUser> token) {
            var user = token.getUser();
            return user.isEmailVerified() || use.userStore().markEmailVerified(user);
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link, String email) {
            mailer.sendEmailVerification(user, link);
        }

    },

    /**
     * A password reset link, which sets a new password, and therefore goes to every user: it is also how a user whose email is not verified recovers. Its use
     * proves that the user controls the email, so it verifies the email too. It forgets every login with remember me and every link of the user, except the one
     * which undoes an email change, and unlinks every login by a provider: whoever linked it need not be the one who controls the email. The verification comes
     * right before the new password: a session of somebody else could turn MFA on in between. So when the email of the user changes during its use, it forgets
     * all of these as well, but keeps the password.
     */
    PASSWORD_RESET(
        SecurityTokenType.PASSWORD_RESET, false, "passwordResetPage", "passwordResetMaxAge", "passwordResetAutoLogin", Duration.ofMinutes(1), Duration.ofDays(1)
    ) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return true;
        }

        @Override
        boolean onVerify(Use use, SecurityToken<SecurityUser> token) {
            var user = token.getUser();
            var passwordHash = use.passwordHash().get();

            return PasswordChanger.changeAndForget(() -> {
                if (!use.userStore().markEmailVerified(user)) {
                    return false;
                }

                use.updatePassword(user, passwordHash);
                return true;
            }, () -> use.forgetLogins(user));
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link, String email) {
            mailer.sendPasswordReset(user, link);
        }

    },

    /** A magic link, which logs in, and therefore goes only to a user whose email is verified, or need not be. */
    MAGIC_LINK(SecurityTokenType.MAGIC_LINK, true, "magicLinkPage", "magicLinkMaxAge", null, Duration.ofMinutes(1), Duration.ofDays(1)) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return user.isEmailVerified() || !emailVerificationRequired;
        }

        @Override
        boolean onVerify(Use use, SecurityToken<SecurityUser> token) {
            return true; // A magic link only logs in.
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link, String email) {
            mailer.sendMagicLink(user, link);
        }

    },

    /**
     * An email change link, which changes the email of a user to the one which is stored with its token, and goes to that new one, so its use verifies it. Only
     * the user itself asks for it, by {@link TokenLinks#sendChange(HttpServletRequest, SecurityUser, String)}, so nobody gets one by email.
     */
    EMAIL_CHANGE(SecurityTokenType.EMAIL_CHANGE, false, "emailChangePage", "emailChangeMaxAge", null, Duration.ofMinutes(1), Duration.ofDays(1)) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return false;
        }

        @Override
        boolean onVerify(Use use, SecurityToken<SecurityUser> token) {
            return use.emailChanges().change(token.getUser(), token.getEmail(), use.notice().get());
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link, String email) {
            mailer.sendEmailChange(user, email, link);
        }

    },

    /**
     * A link which undoes an email change, and goes to the old email, which is stored with its token. {@link EmailChanges} creates it for the new email, so it
     * works only as long as the user has that one. Its use sets a new password, and forgets every login as a password reset does, because whoever changed the
     * email knows the old password. The email comes last: when that fails, also because the user got another email meanwhile, it throws, so the link stays
     * usable.
     */
    EMAIL_CHANGE_UNDO(
        SecurityTokenType.EMAIL_CHANGE_UNDO, false, "emailChangeUndoPage", "emailChangeUndoGracePeriod", null, Duration.ofDays(1), Duration.ofDays(30)
    ) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return false;
        }

        @Override
        boolean onVerify(Use use, SecurityToken<SecurityUser> token) {
            var user = token.getUser();
            var oldEmail = token.getEmail();
            var passwordHash = use.passwordHash().get();
            PasswordChanger.changeAndForget(() -> {
                use.updatePassword(user, passwordHash);
                return true;
            }, () -> use.forgetLogins(user));

            if (!use.userStore().updateEmail(user, oldEmail)) {
                throw new IllegalStateException(EMAIL_NOT_RESTORED);
            }

            use.emailChanges().forgetChangedBack(user);
            return true;
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link, String email) {
            mailer.sendEmailChangeNotice(user, email, Optional.ofNullable(link));
        }

    },

    /**
     * An account deletion link, which deletes the user. Only the user itself asks for it, by {@link TokenLinks#sendDeletion(HttpServletRequest, SecurityUser)},
     * so nobody gets one by email. It forgets every login with remember me and every link of the user before the deletion: a token store may not find a deleted
     * user, and a user who is gone gets no new ones.
     */
    ACCOUNT_DELETION(
        SecurityTokenType.ACCOUNT_DELETION, false, "accountDeletionPage", "accountDeletionMaxAge", null, Duration.ofMinutes(1), Duration.ofDays(1)
    ) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return false;
        }

        @Override
        boolean onVerify(Use use, SecurityToken<SecurityUser> token) {
            var user = token.getUser();
            PasswordChanger.forgetLogins(use.tokenStore(), user, true);
            use.userStore().deleteUser(user);
            return true;
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link, String email) {
            mailer.sendAccountDeletion(user, link);
        }

    };

    private static final String EMAIL_NOT_RESTORED = "The email change is not undone, because the user has another email by now.";

    /**
     * What {@link LinkKind#onVerify(Use, SecurityToken)} works with: the stores of the application, and the hash of the new password, which is computed only
     * when needed.
     *
     * @param userStore The user store of the application.
     * @param tokenStore The token store of the application.
     * @param passwordHash The hash of the new password, for {@link LinkKind#PASSWORD_RESET} and {@link LinkKind#EMAIL_CHANGE_UNDO}.
     * @param onPasswordStored What to run once the new password of a user is stored, also when a later step throws.
     * @param unblockPassword What unblocks the password of a user, see {@link LoginFailures#reset}.
     * @param unlinkProviders What unlinks every login by a provider from a user.
     * @param notice How the old email is told about an email change, for {@link LinkKind#EMAIL_CHANGE}.
     */
    record Use(
        SecurityUserStore<SecurityUser> userStore, SecurityTokenStore<SecurityUser> tokenStore, Supplier<String> passwordHash,
        Consumer<SecurityUser> onPasswordStored, Consumer<SecurityUser> unblockPassword, Consumer<SecurityUser> unlinkProviders,
        Supplier<EmailChanges.Notice> notice
    ) {

        EmailChanges emailChanges() {
            return new EmailChanges(userStore, tokenStore);
        }

        /**
         * Stores the given hash of the new password of the given user, and unblocks the password.
         */
        void updatePassword(SecurityUser user, String passwordHash) {
            userStore.updatePasswordHash(user, passwordHash);
            onPasswordStored.accept(user);
            unblockPassword.accept(user);
        }

        /**
         * Forgets every login with remember me and every link of the given user, except the one which undoes an email change, and unlinks every login by a
         * provider.
         */
        void forgetLogins(SecurityUser user) {
            unlinkProviders.accept(user);
            PasswordChanger.forgetLogins(tokenStore, user, true);
        }

    }

    private final SecurityTokenType tokenType;
    private final boolean needsVerifiedEmail;
    private final String pageAttribute;
    private final String maxAgeAttribute;
    private final String loginAttribute;
    private final Duration minMaxAge;
    private final Duration maxMaxAge;

    LinkKind(
        SecurityTokenType tokenType, boolean needsVerifiedEmail, String pageAttribute, String maxAgeAttribute, String loginAttribute, Duration minMaxAge,
        Duration maxMaxAge
    )
    {
        this.tokenType = tokenType;
        this.needsVerifiedEmail = needsVerifiedEmail;
        this.pageAttribute = pageAttribute;
        this.maxAgeAttribute = maxAgeAttribute;
        this.loginAttribute = loginAttribute;
        this.minMaxAge = minMaxAge;
        this.maxMaxAge = maxMaxAge;
    }

    SecurityTokenType tokenType() {
        return tokenType;
    }

    /**
     * Returns whether a link of this kind needs a verified email, so that {@link SecurityConfig#emailVerificationRequired()} applies to it. A link of another
     * kind verifies the email itself.
     */
    boolean needsVerifiedEmail() {
        return needsVerifiedEmail;
    }

    String pageAttribute() {
        return pageAttribute;
    }

    String maxAgeAttribute() {
        return maxAgeAttribute;
    }

    /**
     * Returns whether a link of this kind opens the {@link SecurityConfig#loginPage()} when it has no page of its own.
     */
    boolean defaultsToLoginPage() {
        return !hasEmail() && this != ACCOUNT_DELETION;
    }

    /**
     * Returns whether the token of a link of this kind is stored with an email: the new one, or the old one to change back to.
     */
    boolean hasEmail() {
        return this == EMAIL_CHANGE || this == EMAIL_CHANGE_UNDO;
    }

    /**
     * Returns whether the user confirmed the request for a link of this kind while logged in, so that the link must end when the password or email of the user
     * changes.
     */
    boolean endsOnUserChange() {
        return this == EMAIL_CHANGE || this == ACCOUNT_DELETION;
    }

    /**
     * Returns the attribute which tells whether a link of this kind logs in, or {@code null} when it has none: a magic link always logs in, a link which
     * changes the email, undoes that, or deletes the account, never.
     */
    String loginAttribute() {
        return loginAttribute;
    }

    Duration minMaxAge() {
        return minMaxAge;
    }

    Duration maxMaxAge() {
        return maxMaxAge;
    }

    /**
     * Returns whether a link of this kind is for the given user, when it is asked by email.
     */
    abstract boolean isFor(SecurityUser user, boolean emailVerificationRequired);

    /**
     * Acts on the use of the given valid token of this kind, after the token is claimed by its deletion; when it throws, the token is stored again. Returns
     * whether it did: {@code false} when the email of the user changed meanwhile, or another user has the new one.
     */
    abstract boolean onVerify(Use use, SecurityToken<SecurityUser> token);

    /**
     * Mails the given link of this kind to the given user by the given mailer. Only that of {@link #EMAIL_CHANGE_UNDO} may be {@code null}: the old email then
     * gets a notice without link. The email is the one which is stored with its token, when it {@link #hasEmail()}, else {@code null}.
     */
    abstract void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link, String email);

}
