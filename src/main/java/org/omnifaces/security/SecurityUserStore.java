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

import java.util.Locale;
import java.util.Optional;

/**
 * Finds and changes users. Typically implemented by the user service of the application, which must be a CDI bean. Emails are passed normalized by
 * {@link #normalizeEmail(String)}: store them the same way.
 * <p>
 * OmniSecurity takes it once and keeps it for the lifetime of the application, as an {@code @Inject} into an {@code @ApplicationScoped} bean would: a
 * {@code @Dependent} one must therefore keep no state per request or per user. A {@code @Stateless} EJB, or an {@code @ApplicationScoped} bean, fits.
 * <p>
 * Note: when using Jakarta Persistence, do not use {@code merge} to manage the user entity. The user which OmniSecurity passes to a method which changes it may
 * be stale: the instance which it found before, without the changes since: those of the application, which may change it beyond the control of OmniSecurity,
 * and those of the calls of OmniSecurity itself, e.g. a password reset calls {@link #markEmailVerified(SecurityUser)} and then
 * {@link #updatePasswordHash(SecurityUser, String)} with the same instance. {@code merge} would write the stale state back, and undo those changes. Update only
 * the asked column by the ID instead, as below.
 * <p>
 * The recommended tables are documented in {@link SecurityUser}.
 * <p>
 * The recommended Jakarta Persistence service implementation:
 *
 * <pre>
 * &#64;ApplicationScoped
 * &#64;Transactional
 * public class YourUserService implements SecurityUserStore&lt;YourUser&gt; {
 *
 *     &#64;PersistenceContext
 *     private EntityManager entityManager;
 *
 *     &#64;Override
 *     public Optional&lt;YourUser&gt; findByCallerUniqueId(String callerUniqueId) {
 *         return Optional.ofNullable(entityManager.find(YourUser.class, Long.valueOf(callerUniqueId)));
 *     }
 *
 *     &#64;Override
 *     public Optional&lt;YourUser&gt; findByEmail(String email) {
 *         return entityManager.createQuery("SELECT u FROM YourUser u WHERE u.email = :email", YourUser.class)
 *             .setParameter("email", email)
 *             .getResultStream()
 *             .findFirst();
 *     }
 *
 *     &#64;Override
 *     public boolean replacePasswordHash(YourUser user, String currentHash, String newHash) {
 *         return isUpdated(
 *             user, entityManager.createQuery("UPDATE YourCredentials c SET c.passwordHash = :newHash WHERE c.userId = :id AND c.passwordHash = :currentHash")
 *                 .setParameter("newHash", newHash)
 *                 .setParameter("id", user.getId())
 *                 .setParameter("currentHash", currentHash)
 *         );
 *     }
 *
 *     // Only for signUp, sendPasswordReset, sendEmailVerification and sendEmailChange.
 *
 *     &#64;Override
 *     public void updatePasswordHash(YourUser user, String passwordHash) {
 *         ensureCredentials(user);
 *         isUpdated(
 *             user, entityManager.createQuery("UPDATE YourCredentials c SET c.passwordHash = :passwordHash WHERE c.userId = :id")
 *                 .setParameter("passwordHash", passwordHash)
 *                 .setParameter("id", user.getId())
 *         );
 *     }
 *
 *     &#64;Override
 *     public boolean markEmailVerified(YourUser user) {
 *         return isUpdated(
 *             user, entityManager.createQuery("UPDATE YourUser u SET u.emailVerified = TRUE WHERE u.id = :id AND u.email = :email")
 *                 .setParameter("id", user.getId())
 *                 .setParameter("email", user.getEmail())
 *         );
 *     }
 *
 *     // Only for sendEmailChange and changeEmail.
 *
 *     &#64;Override
 *     public boolean updateEmail(YourUser user, String newEmail) {
 *         return isUpdated(
 *             user, entityManager.createQuery("UPDATE YourUser u SET u.email = :newEmail, u.emailVerified = TRUE WHERE u.id = :id AND u.email = :email")
 *                 .setParameter("newEmail", newEmail)
 *                 .setParameter("id", user.getId())
 *                 .setParameter("email", user.getEmail())
 *         );
 *     }
 *
 *     private boolean isUpdated(YourUser user, Query update) {
 *         if (update.executeUpdate() == 0) {
 *             return false;
 *         }
 *
 *         entityManager.refresh(entityManager.find(YourUser.class, user.getId())); // A transaction which found the user before has its old state.
 *         return true;
 *     }
 *
 *     private void ensureCredentials(YourUser user) {
 *         entityManager.find(YourUser.class, user.getId()).ensureCredentials();
 *         entityManager.flush(); // Not every provider does so before an UPDATE query.
 *     }
 *
 *     // Only for MFA.
 *
 *     &#64;Override
 *     public boolean createTotpSecret(YourUser user, String totpSecret, long timeStep) {
 *         ensureCredentials(user);
 *         return isUpdated(
 *             user,
 *             entityManager
 *                 .createQuery(
 *                     "UPDATE YourCredentials c SET c.totpSecret = :totpSecret, c.totpTimeStep = :timeStep WHERE c.userId = :id AND c.totpSecret IS NULL"
 *                 )
 *                 .setParameter("totpSecret", totpSecret)
 *                 .setParameter("timeStep", timeStep)
 *                 .setParameter("id", user.getId())
 *         );
 *     }
 *
 *     &#64;Override
 *     public boolean updateTotpTimeStep(YourUser user, long timeStep) {
 *         return entityManager.createQuery("UPDATE YourCredentials c SET c.totpTimeStep = :timeStep WHERE c.userId = :id AND c.totpTimeStep &lt; :timeStep")
 *             .setParameter("timeStep", timeStep)
 *             .setParameter("id", user.getId())
 *             .executeUpdate() &gt; 0;
 *     }
 *
 *     &#64;Override
 *     public void deleteTotpSecret(YourUser user) {
 *         entityManager.createQuery("UPDATE YourCredentials c SET c.totpSecret = NULL WHERE c.userId = :id").setParameter("id", user.getId()).executeUpdate();
 *     }
 *
 *     // Only for deleteAccount.
 *
 *     &#64;Override
 *     public void deleteUser(YourUser user) {
 *         entityManager.remove(entityManager.find(YourUser.class, user.getId()));
 *     }
 *
 *     // Only for maxLoginFailures.
 *
 *     &#64;Override
 *     public void addLoginFailure(YourUser user) {
 *         isUpdated(
 *             user, entityManager.createQuery("UPDATE YourCredentials c SET c.loginFailures = c.loginFailures + 1 WHERE c.userId = :id")
 *                 .setParameter("id", user.getId())
 *         );
 *     }
 *
 *     &#64;Override
 *     public void resetLoginFailures(YourUser user) {
 *         isUpdated(
 *             user, entityManager.createQuery("UPDATE YourCredentials c SET c.loginFailures = 0 WHERE c.userId = :id").setParameter("id", user.getId())
 *         );
 *     }
 *
 * }
 * </pre>
 *
 * @param <U> The user type.
 */
public interface SecurityUserStore<U extends SecurityUser> {

    /**
     * Returns the user with the given unique ID: the one whose {@link SecurityUser#getCallerUniqueId()} returns it. OmniSecurity calls this to obtain the
     * logged-in user, see {@link SecurityAuthenticator#getUser()}, and with {@link SecurityConfig#refreshLoginOnUserChange()} on every request of a logged-in
     * session: keep it fast, by the primary key or an index on the column of the ID. When you cache it, every node of a cluster must see the cache changed,
     * else a login after a password change fails on a node which still has the old user.
     * <p>
     * The ID never changes and is never given to another user, unlike an email, see {@link SecurityUser#getCallerUniqueId()}. Only when your application
     * guarantees the same for the email, and {@link SecurityUser#getCallerUniqueId()} returns {@link SecurityUser#getEmail()}, let this return
     * {@code findByEmail(SecurityUserStore.normalizeEmail(callerUniqueId))}.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param callerUniqueId The unique ID of the user, see {@link SecurityUser#getCallerUniqueId()}.
     * @return The user with the given unique ID, if any.
     */
    Optional<U> findByCallerUniqueId(String callerUniqueId);

    /**
     * Returns the user with the given email. It may normalize the email further, e.g. drop a {@code +tag} of the local part for the mail providers which ignore
     * it, so that one mailbox has one user. {@link SecurityUser#getEmail()} must nevertheless return the email as it was stored, because the links are mailed
     * to it and are bound to it. So keep the further normalized email in a unique column of its own, and look the user up by that one.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param email The email, normalized by {@link #normalizeEmail(String)}.
     * @return The user with the given email, if any.
     */
    Optional<U> findByEmail(String email);

    /**
     * Returns whether a user has the given email. The default returns whether {@link #findByEmail(String)} finds one. Override this method whenever you use
     * OmniSecurity-provided sign-up facility or {@link SecurityAuthenticator#sendEmailChange(String, String)}, and {@link #findByEmail(String)} hides specific
     * users, e.g. blocked users. It must find those too, else a sign-up or an email change with their email fails on the unique constraint of the email, which
     * tells that the email is registered. When {@link #findByEmail(String)} normalizes the email further, e.g. drops a {@code +tag}, do the same here; a user
     * can then not change the email to one with another tag of the same mailbox.
     * <p>
     * OmniSecurity calls it before it lets the application store a new user, by {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)} or
     * {@link SecurityExternalLoginStore#createUser(String, SecurityOAuthUser)}, and before it mails an email change link or changes the email of a user, by
     * {@link SecurityAuthenticator#sendEmailChange(String, String)}, {@link SecurityAuthenticator#changeEmail(String)} or
     * {@link SecurityAuthenticator#undoEmailChange(String, String)}.
     *
     * @param email The email, normalized by {@link #normalizeEmail(String)}.
     * @return Whether a user has the given email, also a hidden one.
     */
    default boolean isEmailInUse(String email) {
        return findByEmail(email).isPresent();
    }

    /**
     * Changes the password hash of the given user, whatever it is now. OmniSecurity calls it after a password reset by
     * {@link SecurityAuthenticator#resetPassword(String, String)}, and when {@link SecurityAuthenticator#undoEmailChange(String, String)} undoes an email
     * change. The default throws {@link UnsupportedOperationException}: an application which uses {@link SecurityAuthenticator#sendPasswordReset(String)} or
     * {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)} must override it and {@link #markEmailVerified(SecurityUser)}. So must one
     * which uses {@link SecurityAuthenticator#sendEmailChange(String, String)}, whose undo needs only this one.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update only the column of the
     * password hash, by the ID, as above. When the user has no row for it yet, insert one. When nothing is stored, throw an exception, else the user is told
     * that the password is changed while it is not.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user.
     * @param passwordHash The new password hash, as generated by {@link SecurityPasswords#hash(String)}.
     */
    default void updatePasswordHash(U user, String passwordHash) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#updatePasswordHash so that we can update password hash.");
    }

    /**
     * Changes the password hash of the given user, if it still is the given current one. OmniSecurity calls it after a password change by
     * {@link SecurityAuthenticator#changePassword(String, String)}, and during login, to replace an outdated hash. Both verify the password first, which takes
     * a while: a password reset meanwhile must win. It must therefore change the hash only when it still is the current one, in a single
     * {@code UPDATE ... WHERE password_hash = :currentHash} as in the example above, and return whether that changed a row. Then refresh the user in the
     * {@code EntityManager}, which may live longer than one call of the store.
     * <p>
     * During login, OmniSecurity logs a failure and lets the login succeed.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user.
     * @param currentHash The password hash which must still be the current one.
     * @param newHash The new password hash, as generated by {@link SecurityPasswords#hash(String)}.
     * @return Whether the password hash was changed; {@code false} when the user has another one by now.
     */
    boolean replacePasswordHash(U user, String currentHash, String newHash);

    /**
     * Records that the given user proved to control its email, so that {@link SecurityUser#isEmailVerified()} returns {@code true} from now on. OmniSecurity
     * calls it when an email verification link of {@link SecurityAuthenticator#sendEmailVerification(String)} or a password reset link of
     * {@link SecurityAuthenticator#sendPasswordReset(String)} is used. For a password reset it does so also when the email is verified already: it must then
     * return {@code true} as well, unless the user has another email by now. The link proves only the {@link SecurityUser#getEmail()} of the given user, and
     * the user may change the email at the same time. It must therefore compare the email and store this at once, e.g. by one
     * {@code UPDATE ... WHERE email = :email} as in the example above, and return whether that changed a row. Then refresh the user in the
     * {@code EntityManager}, which may live longer than one call of the store. The default throws {@link UnsupportedOperationException}: an application which
     * sends email verification or password reset links must override it.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID and email.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user, with the email which the link proved.
     * @return Whether the email is verified now; {@code false} when the user has another email by now, and the link then fails.
     */
    default boolean markEmailVerified(U user) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#markEmailVerified so that we can mark email verified.");
    }

    /**
     * Changes the email of the given user, and records that the user proved to control the new one, so that {@link SecurityUser#isEmailVerified()} returns
     * {@code true}. OmniSecurity calls it when an email change link of {@link SecurityAuthenticator#sendEmailChange(String, String)}, or the link which undoes
     * the change, is used, after {@link #isEmailInUse(String)} returned {@code false}. The email of the user may change at the same time, and only one of both
     * may win. It must therefore compare the current email and store the new one at once, e.g. by one {@code UPDATE ... WHERE email = :email} as in the example
     * above, and return whether that changed a row. Then refresh the user in the {@code EntityManager}, which may live longer than one call of the store. When
     * another user got the new email meanwhile, let the exception of the unique constraint through. The default throws {@link UnsupportedOperationException}:
     * an application which uses {@link SecurityAuthenticator#sendEmailChange(String, String)} must override it.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID and email.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user, with the current email.
     * @param newEmail The new email, normalized by {@link #normalizeEmail(String)}. Store it as is. When {@link #findByEmail(String)} normalizes further,
     * update the column with that form too.
     * @return Whether the email was changed; {@code false} when the user has another one by now.
     */
    default boolean updateEmail(U user, String newEmail) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#updateEmail so that we can update email.");
    }

    /**
     * Gives the given user, who has no secret yet, the secret which it shares with its authenticator app, and the last used time step, see
     * {@link #updateTotpTimeStep(SecurityUser, long)}. OmniSecurity calls it when the user turns MFA on. It must check and store the secret at once, e.g. by an
     * {@code UPDATE ... WHERE totp_secret IS NULL} as in the example above, so that one of two calls at the same time stores its secret, and return whether it
     * did. From then on, also within the same request, {@link #findByCallerUniqueId(String)} must return a user with this secret, else turning MFA on fails:
     * when an {@code EntityManager} lives longer than one call of the store, refresh the user in it. The default throws {@link UnsupportedOperationException}:
     * an application which offers MFA must override it, {@link #deleteTotpSecret(SecurityUser)}, {@link #updateTotpTimeStep(SecurityUser, long)} and
     * {@link SecurityUser#getTotpSecret()}.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user.
     * @param totpSecret The secret, encrypted with the {@link SecurityConfig#totpSecretKey()}. Store it as is.
     * @param timeStep The time step of the code which confirmed the secret.
     * @return Whether the secret was stored; {@code false} when the user has one already.
     */
    default boolean createTotpSecret(U user, String totpSecret, long timeStep) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#createTotpSecret so that we can create TOTP secret for MFA.");
    }

    /**
     * Changes the last used time step of the given user, if it is lower than the given one. A code of an authenticator app is accepted only when this changed
     * it, so a code works once, also when it is sent twice at the same time. It must therefore change the time step only when it is lower, in a single
     * {@code UPDATE ... WHERE totp_time_step < :timeStep} as in the example above, and return whether that changed a row. OmniSecurity also calls it right
     * before {@link #createTotpSecret(SecurityUser, String, long)}, with time step 0, which changes nothing: so MFA cannot be turned on without it. The default
     * throws {@link UnsupportedOperationException}.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user.
     * @param timeStep The time step of the code.
     * @return Whether the last used time step was changed.
     */
    default boolean updateTotpTimeStep(U user, long timeStep) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#updateTotpTimeStep so that we can update TOTP time step for MFA.");
    }

    /**
     * Deletes the secret which the given user shares with its authenticator app. OmniSecurity calls it when the user turns MFA off, and when turning it on
     * failed halfway. The default throws {@link UnsupportedOperationException}, see {@link #createTotpSecret(SecurityUser, String, long)}.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user.
     */
    default void deleteTotpSecret(U user) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#deleteTotpSecret so that we can delete TOTP secret for MFA.");
    }

    /**
     * Adds one to the {@link SecurityUser#getLoginFailures()} of the given user. OmniSecurity calls it after a wrong password or MFA code, only when
     * {@link SecurityConfig#maxLoginFailures()} is on. Let the database add it in one statement, as the example in {@link SecurityUserStore} does, else wrong
     * passwords which are tried at the same time count as one. The default throws {@link UnsupportedOperationException}.
     * <p>
     * See the tables recommended in {@link SecurityUser}.
     *
     * @param user The user.
     */
    default void addLoginFailure(U user) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#addLoginFailure so that we can limit login failures.");
    }

    /**
     * Sets the {@link SecurityUser#getLoginFailures()} of the given user back to zero. OmniSecurity calls it after a right password or MFA code, a password
     * reset and the undo of an email change, only when {@link SecurityConfig#maxLoginFailures()} is on. Your application can call it to let an administrator
     * unblock the password of a user. The default throws {@link UnsupportedOperationException}.
     *
     * @param user The user.
     */
    default void resetLoginFailures(U user) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#resetLoginFailures so that we can limit login failures.");
    }

    /**
     * Deletes the given user, or marks it as deleted. OmniSecurity calls it when an account deletion link of
     * {@link SecurityAuthenticator#sendAccountDeletion(String, String)} is used. It must have committed when it returns.
     * <p>
     * When it deletes the user, the {@code ON DELETE CASCADE} of the tables recommended in {@link SecurityToken} and {@link SecurityExternalLoginStore} deletes
     * the tokens and the linked providers. When it marks the user as deleted, e.g. for a waiting period, {@link #findByCallerUniqueId(String)},
     * {@link #findByEmail(String)} and {@link SecurityExternalLoginStore#findByExternalLogin(String, String)} must no longer return the user: that ends its
     * sessions and refuses every login. Never give the {@link SecurityUser#getCallerUniqueId()} of the user to a new one.
     * <p>
     * When it throws, the link stays usable. The default throws {@link UnsupportedOperationException}: an application which uses
     * {@link SecurityAuthenticator#sendAccountDeletion(String, String)} must override it.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Find it by its ID.
     *
     * @param user The user.
     */
    default void deleteUser(U user) {
        throw new UnsupportedOperationException("Please implement SecurityUserStore#deleteUser so that we can delete user.");
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the given email as OmniSecurity passes it to {@link #findByEmail(String)}: without surrounding whitespace, and lower cased by
     * {@link Locale#ROOT}. Use it to store an email, e.g. on sign-up or when a user changes it, else a login may not find the user.
     *
     * @param email The email as the user typed it.
     * @return The normalized email.
     */
    static String normalizeEmail(String email) {
        return email.strip().toLowerCase(Locale.ROOT);
    }

}
