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
import java.util.function.Consumer;
import java.util.function.Supplier;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMailer;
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
        boolean onVerify(Use use, SecurityUser user) {
            return user.isEmailVerified() || use.userStore().markEmailVerified(user);
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link) {
            mailer.sendEmailVerification(user, link);
        }

    },

    /**
     * A password reset link, which sets a new password, and therefore goes to every user: it is also how a user whose email is not verified recovers. Its use
     * proves that the user controls the email, so it verifies the email too. It forgets every login with remember me and every link of the user, and unlinks
     * every login by a provider: whoever linked it need not be the one who controls the email. The verification comes right before the new password: a session
     * of somebody else could turn MFA on in between. So when the email of the user changes during its use, it forgets all of these as well, but keeps the
     * password.
     */
    PASSWORD_RESET(
        SecurityTokenType.PASSWORD_RESET, false, "passwordResetPage", "passwordResetMaxAge", "passwordResetAutoLogin", Duration.ofMinutes(1), Duration.ofDays(1)
    ) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return true;
        }

        @Override
        boolean onVerify(Use use, SecurityUser user) {
            var passwordHash = use.passwordHash().get();

            return PasswordChanger.changeAndForget(() -> {
                if (!use.userStore().markEmailVerified(user)) {
                    return false;
                }

                use.userStore().updatePasswordHash(user, passwordHash);
                return true;
            }, () -> {
                use.unlinkProviders().accept(user);
                PasswordChanger.forgetLogins(use.tokenStore(), user, true);
            });
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link) {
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
        boolean onVerify(Use use, SecurityUser user) {
            return true; // A magic link only logs in.
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link) {
            mailer.sendMagicLink(user, link);
        }

    };

    /**
     * What {@link LinkKind#onVerify(Use, SecurityUser)} works with: the stores of the application, and the hash of the new password, which is computed only
     * when needed.
     *
     * @param userStore The user store of the application.
     * @param tokenStore The token store of the application.
     * @param passwordHash The hash of the new password, for {@link LinkKind#PASSWORD_RESET}.
     * @param unlinkProviders What unlinks every login by a provider from a user.
     */
    record Use(
        SecurityUserStore<SecurityUser> userStore, SecurityTokenStore<SecurityUser> tokenStore, Supplier<String> passwordHash,
        Consumer<SecurityUser> unlinkProviders
    ) {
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
     * Returns the attribute which tells whether a link of this kind logs in, or {@code null} when it always logs in.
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
     * Returns whether a link of this kind is for the given user.
     */
    abstract boolean isFor(SecurityUser user, boolean emailVerificationRequired);

    /**
     * Acts on the use of a valid token of this kind of the given user, after the token is claimed by its deletion; when it throws, the token is stored again.
     * Returns whether the link still is for the current email of the user.
     */
    abstract boolean onVerify(Use use, SecurityUser user);

    /**
     * Mails the given link of this kind to the given user by the given mailer.
     */
    abstract void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link);

}
