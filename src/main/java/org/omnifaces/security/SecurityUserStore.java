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
 * Finds and changes users. Typically implemented by the user service of the application, which must be a CDI bean. Emails are passed lower cased by
 * {@link Locale#ROOT}.
 * <p>
 * OmniSecurity takes it once and keeps it for the lifetime of the application, as an {@code @Inject} into an {@code @ApplicationScoped} bean would: a
 * {@code @Dependent} one must therefore keep no state per request or per user. A {@code @Stateless} EJB, or an {@code @ApplicationScoped} bean, fits.
 * <p>
 * Note: when using JPA, do not use {@code merge} to manage the user entity. The user which OmniSecurity passes to a method which changes it may be stale: the
 * instance which it found before, without the changes since: those of the application, which may change it beyond the control of OmniSecurity, and those of the
 * calls of OmniSecurity itself, e.g. a password reset calls {@link #updatePasswordHash(SecurityUser, String)} and then {@link #markEmailVerified(SecurityUser)}
 * with the same instance. {@code merge} would write the stale state back, and undo those changes. Find the entity by its ID instead, as below, and change only
 * what the method asks.
 * <p>
 * The recommended user table is documented in {@link SecurityUser}.
 * <p>
 * The recommended JPA service implementation:
 *
 * <pre>
 * &#64;ApplicationScoped
 * &#64;Transactional
 * public class UserService implements SecurityUserStore&lt;User&gt; {
 *
 *     &#64;PersistenceContext
 *     private EntityManager entityManager;
 *
 *     &#64;Override
 *     public Optional&lt;User&gt; findByEmail(String email) {
 *         return entityManager.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
 *             .setParameter("email", email)
 *             .getResultStream()
 *             .findFirst();
 *     }
 *
 *     &#64;Override
 *     public void updatePasswordHash(User user, String passwordHash) {
 *         entityManager.find(User.class, user.getId()).setPasswordHash(passwordHash);
 *     }
 *
 *     &#64;Override
 *     public void markEmailVerified(User user) {
 *         entityManager.find(User.class, user.getId()).setEmailVerified(true);
 *     }
 *
 *     // Only for MFA.
 *
 *     &#64;Override
 *     public boolean createTotpSecret(User user, String totpSecret, long timeStep) {
 *         return entityManager
 *             .createQuery("UPDATE User u SET u.totpSecret = :totpSecret, u.totpTimeStep = :timeStep WHERE u.id = :id AND u.totpSecret IS NULL")
 *             .setParameter("totpSecret", totpSecret)
 *             .setParameter("timeStep", timeStep)
 *             .setParameter("id", user.getId())
 *             .executeUpdate() &gt; 0;
 *     }
 *
 *     &#64;Override
 *     public boolean updateTotpTimeStep(User user, long timeStep) {
 *         return entityManager.createQuery("UPDATE User u SET u.totpTimeStep = :timeStep WHERE u.id = :id AND u.totpTimeStep &lt; :timeStep")
 *             .setParameter("timeStep", timeStep)
 *             .setParameter("id", user.getId())
 *             .executeUpdate() &gt; 0;
 *     }
 *
 *     &#64;Override
 *     public void deleteTotpSecret(User user) {
 *         entityManager.createQuery("UPDATE User u SET u.totpSecret = NULL WHERE u.id = :id").setParameter("id", user.getId()).executeUpdate();
 *     }
 *
 * }
 * </pre>
 *
 * @param <U> The user type.
 */
public interface SecurityUserStore<U extends SecurityUser> {

    /**
     * Returns the user with the given caller name. OmniSecurity calls this to obtain the logged-in user, see {@link SecurityAuthenticator#getUser()}, with the
     * name which {@link SecurityUser#getCallerName()} returned at login, and with {@link SecurityConfig#refreshLoginOnUserChange()} on every request of a
     * logged-in session: keep it fast, e.g. by a second-level cache of the user entity, which in a cluster every node must see changed. The default returns
     * {@link #findByEmail(String)}, matching the default of {@link SecurityUser#getCallerName()}. Override both or neither.
     * <p>
     * See the user table recommended in {@link SecurityUser}.
     *
     * @param callerName The caller name, see {@link SecurityUser#getCallerName()}.
     * @return The user with the given caller name, if any.
     */
    default Optional<U> findByCallerName(String callerName) {
        return findByEmail(callerName);
    }

    /**
     * Returns the user with the given email. It may normalize the email further, e.g. drop a {@code +tag} of the local part for the mail providers which ignore
     * it, so that one mailbox has one user.
     * <p>
     * See the user table recommended in {@link SecurityUser}.
     *
     * @param email The email, lower cased.
     * @return The user with the given email, if any.
     */
    Optional<U> findByEmail(String email);

    /**
     * Changes the password hash of the given user, e.g. after a password reset, or a password change by
     * {@link SecurityAuthenticator#changePassword(String, String)}. OmniSecurity also calls it during login, to replace an outdated hash; it then logs a
     * failure and lets the login succeed. It may run in the transaction of the code which logs in: give it its own transaction, e.g.
     * {@code @Transactional(REQUIRES_NEW)}, when its failure must not roll back that transaction.
     * <p>
     * When using JPA, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Find the entity by its ID, and change only its
     * password hash.
     * <p>
     * See the user table recommended in {@link SecurityUser}.
     *
     * @param user The user.
     * @param passwordHash The new password hash, as generated by {@link SecurityPasswords#hash(String)}.
     */
    void updatePasswordHash(U user, String passwordHash);

    /**
     * Records that the given user proved to control its email, so that {@link SecurityUser#isEmailVerified()} returns {@code true} from now on. OmniSecurity
     * calls it when an email verification link of {@link SecurityAuthenticator#sendEmailVerification(String)} or a password reset link of
     * {@link SecurityAuthenticator#sendPasswordReset(String)} is used by a user whose email is not verified yet.
     * <p>
     * When using JPA, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Find the entity by its ID, and change only whether
     * its email is verified.
     * <p>
     * See the user table recommended in {@link SecurityUser}.
     *
     * @param user The user.
     */
    void markEmailVerified(U user);

    /**
     * Gives the given user, who has no secret yet, the secret which it shares with its authenticator app, and the last used time step, see
     * {@link #updateTotpTimeStep(SecurityUser, long)}. OmniSecurity calls it when the user turns MFA on. It must check and store the secret at once, e.g. by an
     * {@code UPDATE ... WHERE totp_secret IS NULL} as in the example above, so that one of two calls at the same time stores its secret, and return whether it
     * did. From then on, also within the same request, {@link #findByCallerName(String)} must return a user with this secret, else turning MFA on fails: when
     * an {@code EntityManager} lives longer than one call of the store, refresh the user in it. The default throws {@link UnsupportedOperationException}: an
     * application which offers MFA must override it, {@link #deleteTotpSecret(SecurityUser)}, {@link #updateTotpTimeStep(SecurityUser, long)} and
     * {@link SecurityUser#getTotpSecret()}.
     * <p>
     * When using JPA, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID.
     * <p>
     * See the user table recommended in {@link SecurityUser}.
     *
     * @param user The user.
     * @param totpSecret The secret, encrypted with the {@link SecurityConfig#totpSecretKey()}. Store it as is.
     * @param timeStep The time step of the code which confirmed the secret.
     * @return Whether the secret was stored; {@code false} when the user has one already.
     */
    default boolean createTotpSecret(U user, String totpSecret, long timeStep) {
        throw new UnsupportedOperationException("MFA needs SecurityUserStore#createTotpSecret.");
    }

    /**
     * Changes the last used time step of the given user, if it is lower than the given one. A code of an authenticator app is accepted only when this changed
     * it, so a code works once, also when it is sent twice at the same time. It must therefore compare and change the time step at once, e.g. by one
     * {@code UPDATE ... WHERE totp_time_step < :timeStep} as in the example above, and return whether that changed a row. OmniSecurity also calls it right
     * before {@link #createTotpSecret(SecurityUser, String, long)}, with time step 0, which changes nothing: so MFA cannot be turned on without it. The default
     * throws {@link UnsupportedOperationException}.
     * <p>
     * When using JPA, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID.
     * <p>
     * See the user table recommended in {@link SecurityUser}.
     *
     * @param user The user.
     * @param timeStep The time step of the code.
     * @return Whether the last used time step was changed.
     */
    default boolean updateTotpTimeStep(U user, long timeStep) {
        throw new UnsupportedOperationException("MFA needs SecurityUserStore#updateTotpTimeStep.");
    }

    /**
     * Deletes the secret which the given user shares with its authenticator app. OmniSecurity calls it when the user turns MFA off, and when turning it on
     * failed halfway. The default throws {@link UnsupportedOperationException}, see {@link #createTotpSecret(SecurityUser, String, long)}.
     * <p>
     * When using JPA, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Update it by its ID.
     * <p>
     * See the user table recommended in {@link SecurityUser}.
     *
     * @param user The user.
     */
    default void deleteTotpSecret(U user) {
        throw new UnsupportedOperationException("MFA needs SecurityUserStore#deleteTotpSecret.");
    }

}
