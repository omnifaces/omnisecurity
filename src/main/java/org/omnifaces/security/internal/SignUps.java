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

import static java.util.Objects.requireNonNull;
import static java.util.logging.Level.FINE;
import static java.util.logging.Level.WARNING;

import java.util.logging.Logger;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.omnifaces.security.SecurityUserCreator;
import org.omnifaces.security.SecurityUserStore;

/**
 * Signs up users, without telling whether an email is registered.
 */
@ApplicationScoped
public class SignUps {

    private static final Logger logger = Logger.getLogger(SignUps.class.getName());

    private static final String CREATE_FAILED = "Storing a new user failed, and its email is in use now, so a password reset link is sent: ";
    private static final String INVALID_EMAIL = "The email must be a valid email address.";

    @Inject
    private UserStores userStores;

    @Inject
    private PasswordHashing passwordHashing;

    @Inject
    private TokenLinks tokenLinks;

    /**
     * Signs up a user by the given creator, and sends an email verification link; when the email is in use already, it sends a password reset link instead,
     * which goes to nobody when {@link SecurityUserStore#findByEmail(String)} hides the user. It checks the arguments and whether links can be sent before it
     * counts for the rate limits, and hashes the password also when the email is in use.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @param password The password as the user typed it.
     * @param creator Stores the user.
     * @return {@code false} when a rate limit refuses it; else {@code true}.
     * @throws NullPointerException When the creator is {@code null}.
     * @throws IllegalArgumentException When the email or the password is invalid.
     * @throws IllegalStateException When links cannot be sent.
     */
    public boolean signUp(String email, String password, SecurityUserCreator creator) {
        requireNonNull(creator, "creator");
        var normalizedEmail = requireEmail(email);
        PasswordRules.requireNew(password);
        tokenLinks.requireSendable(LinkKind.EMAIL_VERIFICATION);
        tokenLinks.requireSendable(LinkKind.PASSWORD_RESET);

        if (!tokenLinks.allowsSend(normalizedEmail)) {
            return false;
        }

        var passwordHash = passwordHashing.hash(password);

        if (userStores.isEmailInUse(normalizedEmail)) {
            tokenLinks.sendCounted(LinkKind.PASSWORD_RESET, normalizedEmail);
        }
        else {
            createAndSend(normalizedEmail, passwordHash, creator);
        }

        return true;
    }

    private void createAndSend(String email, String passwordHash, SecurityUserCreator creator) {
        boolean created;

        try {
            created = creator.create(email, passwordHash);
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            if (!isInUseAfter(e, email)) {
                throw e;
            }

            logCreateFailure(e);
            tokenLinks.sendCounted(LinkKind.PASSWORD_RESET, email);
            return;
        }

        if (created) {
            tokenLinks.sendCounted(LinkKind.EMAIL_VERIFICATION, email);
        }
    }

    /**
     * Returns whether the given email is in use after the creator threw the given exception, thus whether another request stored it meanwhile. When the lookup
     * fails too, it adds that failure to the given exception as suppressed.
     */
    private boolean isInUseAfter(Exception failure, String email) {
        try {
            return userStores.isEmailInUse(email);
        }
        catch (Exception e) {
            failure.addSuppressed(e);
            return false;
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String requireEmail(String email) {
        var normalized = email == null ? "" : SecurityUserStore.normalizeEmail(email);

        if (!RateLimits.isEmail(normalized)) {
            throw new IllegalArgumentException(INVALID_EMAIL);
        }

        return normalized;
    }

    private static void logCreateFailure(Exception e) {
        logger.log(WARNING, () -> CREATE_FAILED + e.getClass().getName());
        logger.log(FINE, CREATE_FAILED, e);
    }

}
