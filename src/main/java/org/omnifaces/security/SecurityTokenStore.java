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

import java.time.Instant;
import java.util.Collection;
import java.util.Optional;

/**
 * Stores tokens. Must be a CDI bean, when the application uses a feature which needs tokens: remember me, email verification links, password reset links, email
 * change links, magic links, account deletion links and MFA. OmniSecurity generates the tokens: the store only ever sees their hashes.
 * <p>
 * OmniSecurity takes it once and keeps it for the lifetime of the application, as an {@code @Inject} into an {@code @ApplicationScoped} bean would: a
 * {@code @Dependent} one must therefore keep no state per request or per user. A {@code @Stateless} EJB, or an {@code @ApplicationScoped} bean, fits.
 * <p>
 * The recommended token table is documented in {@link SecurityToken}. Each login by remember me cookie keeps the old token as
 * {@link SecurityTokenType#REMEMBER_ME_ROTATED} until it expires, so the table holds a row per such login within {@link SecurityConfig#rememberMeMaxAge()}.
 * <p>
 * Note: when using Jakarta Persistence, do not use {@code merge} to manage the user entity. The user which OmniSecurity passes may be stale, see
 * {@link SecurityUserStore}, and {@code merge} would write its stale state back. Refer to it by its ID instead, e.g. by {@code getReference} as below.
 * <p>
 * The recommended Jakarta Persistence service implementation is below. OpenJPA, which TomEE has, takes no {@code Instant} as query parameter: there, map
 * {@code expires} of the entity as {@code LocalDateTime}, and pass {@code LocalDateTime.ofInstant(instant, ZoneOffset.UTC)} wherever it has an {@code Instant}.
 *
 * <pre>
 * &#64;ApplicationScoped
 * &#64;Transactional
 * public class YourTokenService implements SecurityTokenStore&lt;YourUser&gt; {
 *
 *     &#64;PersistenceContext
 *     private EntityManager entityManager;
 *
 *     &#64;Override
 *     public void persist(YourUser user, String hash, SecurityTokenType type, Instant expires) {
 *         entityManager.persist(new YourLoginToken(entityManager.getReference(YourUser.class, user.getId()), hash, type.name(), expires));
 *     }
 *
 *     &#64;Override
 *     public Optional&lt;YourLoginToken&gt; find(String hash, SecurityTokenType type) {
 *         return entityManager
 *             .createQuery("SELECT t FROM YourLoginToken t WHERE t.hash = :hash AND t.type = :type AND t.expires &gt; :now", YourLoginToken.class)
 *             .setParameter("hash", hash)
 *             .setParameter("type", type.name())
 *             .setParameter("now", Instant.now())
 *             .getResultStream()
 *             .findFirst();
 *     }
 *
 *     &#64;Override
 *     public boolean update(String hash, SecurityTokenType type, Instant expires) {
 *         return entityManager.createQuery("UPDATE YourLoginToken t SET t.type = :type, t.expires = :expires WHERE t.hash = :hash AND t.type &lt;&gt; :type")
 *             .setParameter("type", type.name())
 *             .setParameter("expires", expires)
 *             .setParameter("hash", hash)
 *             .executeUpdate() &gt; 0;
 *     }
 *
 *     &#64;Override
 *     public boolean delete(String hash) {
 *         return entityManager.createQuery("DELETE FROM YourLoginToken t WHERE t.hash = :hash").setParameter("hash", hash).executeUpdate() &gt; 0;
 *     }
 *
 *     &#64;Override
 *     public void deleteStale(YourUser user, SecurityTokenType type) {
 *         entityManager.createQuery("DELETE FROM YourLoginToken t WHERE t.user = :user AND (t.expires &lt;= :now OR t.type = :type)")
 *             .setParameter("user", entityManager.getReference(YourUser.class, user.getId()))
 *             .setParameter("now", Instant.now())
 *             .setParameter("type", Objects.toString(type, null))
 *             .executeUpdate();
 *     }
 *
 *     &#64;Override
 *     public void deleteOthers(YourUser user, SecurityTokenType type, String hash) {
 *         entityManager.createQuery("DELETE FROM YourLoginToken t WHERE t.user = :user AND t.type = :type AND t.hash &lt;&gt; :hash")
 *             .setParameter("user", entityManager.getReference(YourUser.class, user.getId()))
 *             .setParameter("type", type.name())
 *             .setParameter("hash", hash)
 *             .executeUpdate();
 *     }
 *
 *     &#64;Override
 *     &#64;Transactional(rollbackOn = Exception.class)
 *     public void replace(YourUser user, Collection&lt;String&gt; hashes, SecurityTokenType type, Instant expires) {
 *         SecurityTokenStore.super.replace(user, hashes, type, expires); // In one transaction.
 *     }
 *
 *     // Only for sendEmailChange, with the optional email column.
 *
 *     &#64;Override
 *     public void persist(YourUser user, String hash, SecurityTokenType type, Instant expires, String email) {
 *         entityManager.persist(new YourLoginToken(entityManager.getReference(YourUser.class, user.getId()), hash, type.name(), expires, email));
 *     }
 *
 * }
 * </pre>
 *
 * @param <U> The user type.
 */
public interface SecurityTokenStore<U extends SecurityUser> {

    /**
     * Persists a new token. OmniSecurity also calls it to store the token of a link again, when the use of the link failed, so that the link stays usable.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param user The user the token belongs to.
     * @param hash The hash of the token. It is unique.
     * @param type The type of the token.
     * @param expires When the token expires.
     */
    void persist(U user, String hash, SecurityTokenType type, Instant expires);

    /**
     * Persists a new token as {@link #persist(SecurityUser, String, SecurityTokenType, Instant)} does, with an email which {@link SecurityToken#getEmail()}
     * then returns. OmniSecurity calls it only for the token of an email change link, with the new email, and for the token of the link which undoes the
     * change, with the old email. The default throws {@link UnsupportedOperationException}: only an application which uses
     * {@link SecurityAuthenticator#sendEmailChange(String, String)} must override it.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param user The user the token belongs to.
     * @param hash The hash of the token. It is unique.
     * @param type The type of the token.
     * @param expires When the token expires.
     * @param email The email to store with the token.
     */
    default void persist(U user, String hash, SecurityTokenType type, Instant expires, String email) {
        throw new UnsupportedOperationException("Please implement SecurityTokenStore#persist with email so that we can change email.");
    }

    /**
     * Returns the token with the given hash when it is of the given type and not expired.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param hash The hash of the token.
     * @param type The type of the token.
     * @return The token with the given hash, if any.
     */
    Optional<? extends SecurityToken<U>> find(String hash, SecurityTokenType type);

    /**
     * Changes the type and the expiry of the token with the given hash, if it is not of the given type yet. A login by remember me cookie rotates the token
     * only when this changed it, so requests which are sent with the same cookie at the same time rotate it once. It must therefore check and change the type
     * at once, e.g. by one {@code UPDATE ... WHERE type <> :type} as in the example above, and return whether that changed a row.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param hash The hash of the token.
     * @param type The new type of the token.
     * @param expires When the token expires from now on.
     * @return Whether a token was changed.
     */
    boolean update(String hash, SecurityTokenType type, Instant expires);

    /**
     * Deletes the token with the given hash, e.g. on logout, or when a link or a recovery code is used. A link or a recovery code works only when this deleted
     * its token, so one which is used twice at the same time works once.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param hash The hash of the token.
     * @return Whether a token was deleted.
     */
    boolean delete(String hash);

    /**
     * Deletes the expired tokens of the given user, and all its tokens of the given type. OmniSecurity calls this before it persists a new token, and with a
     * type by {@link SecurityAuthenticator#forgetRememberMe(SecurityUser)}, by {@link SecurityAuthenticator#revokeLogins(SecurityUser)}, by
     * {@link SecurityAuthenticator#sendEmailVerification(String)}, by {@link SecurityAuthenticator#sendPasswordReset(String)}, by
     * {@link SecurityAuthenticator#resetPassword(String, String)}, by {@link SecurityAuthenticator#changePassword(String, String)}, by
     * {@link SecurityAuthenticator#sendMagicLink(String)}, by {@link SecurityAuthenticator#sendEmailChange(String, String)}, by
     * {@link SecurityAuthenticator#changeEmail(String)}, by {@link SecurityAuthenticator#undoEmailChange(String, String)}, by
     * {@link SecurityAuthenticator#enableMfa(String, String)}, by {@link SecurityAuthenticator#disableMfa(String)}, by
     * {@link SecurityAuthenticator#replaceRecoveryCodes(String)}, by {@link SecurityAuthenticator#unlinkProvider(String)}, by
     * {@link SecurityAuthenticator#sendAccountDeletion(String, String)}, by {@link SecurityAuthenticator#deleteAccount(String)}, and when a
     * {@link SecurityTokenType#REMEMBER_ME_ROTATED} token is used after its grace period or by a logout.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param user The user.
     * @param type The type of which all tokens are deleted, or {@code null} to delete only the expired tokens.
     */
    void deleteStale(U user, SecurityTokenType type);

    /**
     * Deletes all tokens of the given type of the given user, except the one with the given hash. OmniSecurity calls it to keep the remember me of the current
     * device, by {@link SecurityAuthenticator#unlinkProvider(String)}. It must never store the excepted token again, e.g. by deleting all and persisting that
     * one: a password reset which deletes it at the same time would then be undone.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param user The user.
     * @param type The type of the tokens to delete.
     * @param hash The hash of the token to keep.
     */
    void deleteOthers(U user, SecurityTokenType type, String hash);

    /**
     * Replaces all tokens of the given type of the given user by new ones with the given hashes. OmniSecurity calls it for a new set of recovery codes. The
     * default calls {@link #deleteStale(SecurityUser, SecurityTokenType)}, and then {@link #persist(SecurityUser, String, SecurityTokenType, Instant)} for each
     * hash. Override it to run in one transaction, as in the example above: when it fails halfway, the user then keeps the old recovery codes.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param user The user the tokens belong to.
     * @param hashes The hashes of the new tokens.
     * @param type The type of the tokens.
     * @param expires When the new tokens expire.
     */
    default void replace(U user, Collection<String> hashes, SecurityTokenType type, Instant expires) {
        deleteStale(user, type);
        hashes.forEach(hash -> persist(user, hash, type, expires));
    }

}
