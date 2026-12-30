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

import static java.util.logging.Level.FINE;
import static java.util.logging.Level.WARNING;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.logging.Logger;
import java.util.stream.Stream;

import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Changes emails, and tracks each change in the token store for {@link SecurityConfig#emailChangeUndoGracePeriod()}, by four rows: the token of the link which
 * undoes the change, and three of {@link SecurityTokenType#EMAIL_CHANGE_LIMIT}. One of these belongs to the user, who cannot change the email again as long as
 * it is there. The others belong to the old email, as it is and without {@code +tag}: nobody else gets it as long as they are there, so that it is free for the
 * undo.
 *
 * @param userStore The user store of the application.
 * @param tokenStore The token store of the application.
 */
record EmailChanges(SecurityUserStore<SecurityUser> userStore, SecurityTokenStore<SecurityUser> tokenStore) {

    private static final String USER_KEY = "email change of user ";
    private static final String EMAIL_KEY = "email change from ";
    private static final String MAILBOX_KEY = "email change from mailbox ";
    private static final String FORGET_FAILED = "The email is changed back, but the limit of the earlier change stays until it expires. The token store failed: ";

    private static final RequiredMethods METHODS = new RequiredMethods("emailChangePage", "leave emailChangePage out");

    private static final Logger logger = Logger.getLogger(EmailChanges.class.getName());

    /**
     * How the old email is told about a change.
     *
     * @param undoMaxAge How long the old email can undo the change, or empty for no undo and no limit.
     * @param mailer What mails the notice to the old email.
     */
    record Notice(Optional<Duration> undoMaxAge, Mailer mailer) {
    }

    @FunctionalInterface
    interface Mailer {

        /**
         * Mails the notice, with the token of the link which undoes the change, or {@code null} when it cannot be undone.
         */
        void mail(SecurityUser user, String oldEmail, String undoToken);

    }

    /**
     * Checks that the stores and the mailer of the application have the methods which change an email: a missing one would else show only once the old email
     * has the notice.
     *
     * @param beanManager The bean manager of the application.
     * @param undoable Whether the old email can undo a change.
     * @throws IllegalStateException When one is missing.
     */
    static void require(BeanManager beanManager, boolean undoable) {
        RequiredMethods.findBean(beanManager, RequiredMethods.USER_STORE).map(Bean::getBeanClass).ifPresent(type -> {
            METHODS.require(SecurityUserStore.class, "updateEmail", type);

            if (undoable) {
                METHODS.require(SecurityUserStore.class, "updatePasswordHash", type);
            }
        });
        RequiredMethods.findBean(beanManager, RequiredMethods.TOKEN_STORE).map(Bean::getBeanClass)
            .ifPresent(type -> METHODS.require(SecurityTokenStore.class, "persist", type));
        RequiredMethods.findBean(beanManager, RequiredMethods.MAILER).map(Bean::getBeanClass).ifPresent(type -> {
            METHODS.require(SecurityMailer.class, "sendEmailChange", type);
            METHODS.require(SecurityMailer.class, "sendEmailChangeNotice", type);

            if (undoable) {
                METHODS.require(SecurityMailer.class, "sendEmailChangeUndoNotice", type);
            }
        });
    }

    /**
     * Returns whether the given normalized email, with or without {@code +tag}, is reserved for a user who changed it: an application may drop the tag.
     */
    static boolean isReserved(SecurityTokenStore<SecurityUser> tokenStore, String email) {
        return findReservations(tokenStore, email).findAny().isPresent();
    }

    /**
     * Returns whether another user than the given one has the given normalized email, or it is reserved for another one. The given user can always take the own
     * old email back, also when another user changed the email of the same mailbox with another {@code +tag}.
     */
    boolean isInUse(SecurityUser user, String email) {
        return userStore.isEmailInUse(email)
            || !isReservedFor(user, email) && findReservations(tokenStore, email).anyMatch(reservation -> !isOf(user, reservation));
    }

    /**
     * Returns whether the given user changed the email within the grace period of the undo, and so cannot change it again.
     */
    boolean isLimited(SecurityUser user) {
        return find(tokenStore, userHash(user)).isPresent();
    }

    /**
     * Returns whether the given normalized email is the old one of the given user, who changed it within the grace period.
     */
    boolean isReservedFor(SecurityUser user, String email) {
        return find(tokenStore, emailHash(email)).filter(reservation -> isOf(user, reservation)).isPresent();
    }

    /**
     * Changes the email of the given user to the given normalized one. The current email gets a notice before the email changes: when that fails, the exception
     * propagates, and the email stays. A change back to the old email is free, and ends the undo and the limit of the earlier change. The notice of any other
     * change of a verified email has a link which undoes it. An email which was never verified gets no such link, because it may be of somebody else.
     *
     * @param user The user.
     * @param newEmail The new email.
     * @param notice How the current email is told about it.
     * @return Whether the email is changed; {@code false} when it is in use, the user changed the email within the grace period, or has another one by now.
     */
    boolean change(SecurityUser user, String newEmail, Notice notice) {
        if (isInUse(user, newEmail)) {
            return false;
        }

        if (isReservedFor(user, newEmail)) {
            return changeBack(user, newEmail, notice);
        }

        if (notice.undoMaxAge().isEmpty() || !user.isEmailVerified()) {
            return changeWithoutUndo(user, newEmail, notice);
        }

        return !isLimited(user) && changeWithUndo(user, newEmail, notice.undoMaxAge().get(), notice.mailer());
    }

    private boolean changeWithoutUndo(SecurityUser user, String newEmail, Notice notice) {
        notice.mailer().mail(user, user.getEmail(), null);
        return userStore.updateEmail(user, newEmail);
    }

    private boolean changeBack(SecurityUser user, String oldEmail, Notice notice) {
        if (!changeWithoutUndo(user, oldEmail, notice)) {
            return false;
        }

        forgetChangedBack(user);
        return true;
    }

    private boolean changeWithUndo(SecurityUser user, String newEmail, Duration maxAge, Mailer mailer) {
        var oldEmail = user.getEmail();
        var expires = Instant.now().plus(maxAge);
        var token = Tokens.generateFor(newEmail);
        tokenStore.deleteStale(user, null);

        if (!claim(user, expires)) {
            return false;
        }

        try {
            reserve(user, emailHash(oldEmail), expires);
            reserve(user, mailboxHash(oldEmail), expires);
            tokenStore.persist(user, Tokens.hash(token), SecurityTokenType.EMAIL_CHANGE_UNDO, expires, oldEmail);
            mailer.mail(user, oldEmail, token);

            if (userStore.updateEmail(user, newEmail)) {
                return true;
            }
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            forgetUnlessChanged(user, oldEmail, e);
            throw e;
        }

        forget(user);
        return false;
    }

    /**
     * Stores the row of the given user, whose hash is unique, so that one of several changes at the same time wins. Returns whether this one did.
     */
    private boolean claim(SecurityUser user, Instant expires) {
        try {
            tokenStore.persist(user, userHash(user), SecurityTokenType.EMAIL_CHANGE_LIMIT, expires);
            return true;
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            if (isLimited(user)) {
                return false;
            }

            throw e;
        }
    }

    /**
     * Stores the row of an old email under the given hash, instead of an expired one, which can be of another user. A valid one stays: another user can have
     * the same mailbox with another {@code +tag}.
     */
    private void reserve(SecurityUser user, String hash, Instant expires) {
        if (find(tokenStore, hash).isEmpty()) {
            tokenStore.delete(hash);
            tokenStore.persist(user, hash, SecurityTokenType.EMAIL_CHANGE_LIMIT, expires);
        }
    }

    /**
     * Ends the undo and the limit of the given user, who has the old email again. A failure is only logged, because the email is changed.
     */
    void forgetChangedBack(SecurityUser user) {
        try {
            forget(user);
        }
        catch (Exception e) {
            logger.log(WARNING, () -> FORGET_FAILED + e.getClass().getName());
            logger.log(FINE, FORGET_FAILED, e);
        }
    }

    /**
     * Ends the undo and the limit of the last change of the given user.
     */
    private void forget(SecurityUser user) {
        tokenStore.deleteStale(user, SecurityTokenType.EMAIL_CHANGE_UNDO);
        tokenStore.deleteStale(user, SecurityTokenType.EMAIL_CHANGE_LIMIT);
    }

    /**
     * Ends the undo and the limit of a change which failed, unless the user has the new email nevertheless, e.g. when the connection broke during the commit,
     * or that is unknown.
     */
    private void forgetUnlessChanged(SecurityUser user, String oldEmail, Exception failure) {
        try {
            if (userStore.findByCallerUniqueId(user.getCallerUniqueId()).filter(found -> oldEmail.equals(found.getEmail())).isPresent()) {
                forget(user);
            }
        }
        catch (Exception e) {
            failure.addSuppressed(e);
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static Stream<SecurityToken<SecurityUser>> findReservations(SecurityTokenStore<SecurityUser> tokenStore, String email) {
        return Stream.of(emailHash(email), mailboxHash(email)).flatMap(hash -> find(tokenStore, hash).stream());
    }

    private static Optional<? extends SecurityToken<SecurityUser>> find(SecurityTokenStore<SecurityUser> tokenStore, String hash) {
        return tokenStore.find(hash, SecurityTokenType.EMAIL_CHANGE_LIMIT).filter(Tokens::isActive);
    }

    private static boolean isOf(SecurityUser user, SecurityToken<SecurityUser> reservation) {
        return reservation.getUser().getCallerUniqueId().equals(user.getCallerUniqueId());
    }

    private static String userHash(SecurityUser user) {
        return Tokens.marker(USER_KEY + user.getCallerUniqueId());
    }

    private static String emailHash(String email) {
        return Tokens.marker(EMAIL_KEY + SecurityUserStore.normalizeEmail(email));
    }

    private static String mailboxHash(String email) {
        return Tokens.marker(MAILBOX_KEY + RateLimits.withoutTag(SecurityUserStore.normalizeEmail(email)));
    }

}
