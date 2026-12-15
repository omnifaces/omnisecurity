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

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * A kind of link with a one-time token, which OmniSecurity mails: its token type, the attributes of its page and max age, and how it is mailed.
 */
public enum LinkKind {

    /** A magic link, which logs in, and therefore goes only to a user whose email is verified, or need not be. */
    MAGIC_LINK(SecurityTokenType.MAGIC_LINK, true, "magicLinkPage", "magicLinkMaxAge", Duration.ofMinutes(1), Duration.ofDays(1)) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return user.isEmailVerified() || !emailVerificationRequired;
        }

        @Override
        void onVerify(SecurityUserStore<SecurityUser> userStore, SecurityUser user) {
            // A magic link only logs in.
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link) {
            mailer.sendMagicLink(user, link);
        }

    },

    /** An email verification link, which verifies the email, and therefore goes only to a user whose email is not verified yet. */
    EMAIL_VERIFICATION(
        SecurityTokenType.EMAIL_VERIFICATION, false, "emailVerificationPage", "emailVerificationMaxAge", Duration.ofMinutes(1), Duration.ofDays(7)
    ) {

        @Override
        boolean isFor(SecurityUser user, boolean emailVerificationRequired) {
            return !user.isEmailVerified();
        }

        @Override
        void onVerify(SecurityUserStore<SecurityUser> userStore, SecurityUser user) {
            if (!user.isEmailVerified()) {
                userStore.markEmailVerified(user);
            }
        }

        @Override
        void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link) {
            mailer.sendEmailVerification(user, link);
        }

    };

    private final SecurityTokenType tokenType;
    private final boolean logsIn;
    private final String pageAttribute;
    private final String maxAgeAttribute;
    private final Duration minMaxAge;
    private final Duration maxMaxAge;

    LinkKind(SecurityTokenType tokenType, boolean logsIn, String pageAttribute, String maxAgeAttribute, Duration minMaxAge, Duration maxMaxAge) {
        this.tokenType = tokenType;
        this.logsIn = logsIn;
        this.pageAttribute = pageAttribute;
        this.maxAgeAttribute = maxAgeAttribute;
        this.minMaxAge = minMaxAge;
        this.maxMaxAge = maxMaxAge;
    }

    SecurityTokenType tokenType() {
        return tokenType;
    }

    /**
     * Returns whether a link of this kind logs in, so that {@link SecurityConfig#emailVerificationRequired()} applies to it.
     */
    boolean logsIn() {
        return logsIn;
    }

    String pageAttribute() {
        return pageAttribute;
    }

    String maxAgeAttribute() {
        return maxAgeAttribute;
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
     * Acts on the use of a valid token of this kind of the given user, before the token is deleted.
     */
    abstract void onVerify(SecurityUserStore<SecurityUser> userStore, SecurityUser user);

    /**
     * Mails the given link of this kind to the given user by the given mailer.
     */
    abstract void mail(SecurityMailer<SecurityUser> mailer, SecurityUser user, URI link);

}
