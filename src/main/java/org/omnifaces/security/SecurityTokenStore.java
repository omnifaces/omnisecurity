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
import java.util.Optional;

/**
 * Stores tokens. Must be a CDI bean, when the application uses a feature which needs tokens: remember me, magic links and email verification links.
 * OmniSecurity generates the tokens: the store only ever sees their hashes.
 * <p>
 * OmniSecurity takes it once and keeps it for the lifetime of the application, as an {@code @Inject} into an {@code @ApplicationScoped} bean would: a
 * {@code @Dependent} one must therefore keep no state per request or per user. A {@code @Stateless} EJB, or an {@code @ApplicationScoped} bean, fits.
 * <p>
 * The recommended token table is documented in {@link SecurityToken}. Each login by remember me cookie keeps the old token as
 * {@link SecurityTokenType#REMEMBER_ME_ROTATED} until it expires, so the table holds a row per such login within {@link SecurityConfig#rememberMeMaxAge()}.
 * <p>
 * The recommended JPA service implementation:
 *
 * <pre>
 * &#64;ApplicationScoped
 * &#64;Transactional
 * public class TokenService implements SecurityTokenStore&lt;User&gt; {
 *
 *     &#64;PersistenceContext
 *     private EntityManager entityManager;
 *
 *     &#64;Override
 *     public void persist(User user, String hash, SecurityTokenType type, Instant expires) {
 *         entityManager.persist(new LoginToken(entityManager.merge(user), hash, type, expires));
 *     }
 *
 *     &#64;Override
 *     public Optional&lt;LoginToken&gt; find(String hash, SecurityTokenType type) {
 *         return entityManager.createQuery("SELECT t FROM LoginToken t WHERE t.hash = :hash AND t.type = :type AND t.expires &gt; :now", LoginToken.class)
 *             .setParameter("hash", hash)
 *             .setParameter("type", type)
 *             .setParameter("now", Instant.now())
 *             .getResultStream()
 *             .findFirst();
 *     }
 *
 *     &#64;Override
 *     public boolean update(String hash, SecurityTokenType type, Instant expires) {
 *         return entityManager.createQuery("UPDATE LoginToken t SET t.type = :type, t.expires = :expires WHERE t.hash = :hash AND t.type &lt;&gt; :type")
 *             .setParameter("type", type)
 *             .setParameter("expires", expires)
 *             .setParameter("hash", hash)
 *             .executeUpdate() &gt; 0;
 *     }
 *
 *     &#64;Override
 *     public boolean delete(String hash) {
 *         return entityManager.createQuery("DELETE FROM LoginToken t WHERE t.hash = :hash").setParameter("hash", hash).executeUpdate() &gt; 0;
 *     }
 *
 *     &#64;Override
 *     public void deleteStale(User user, SecurityTokenType type) {
 *         entityManager.createQuery("DELETE FROM LoginToken t WHERE t.user = :user AND (t.expires &lt;= :now OR t.type = :type)")
 *             .setParameter("user", entityManager.merge(user))
 *             .setParameter("now", Instant.now())
 *             .setParameter("type", type)
 *             .executeUpdate();
 *     }
 *
 * }
 * </pre>
 *
 * @param <U> The user type.
 */
public interface SecurityTokenStore<U extends SecurityUser> {

    /**
     * Persists a new token.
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
     * Deletes the token with the given hash, e.g. on logout, or when a link is used. A link works only when this deleted its token, so a link which is used
     * twice at the same time works once.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param hash The hash of the token.
     * @return Whether a token was deleted.
     */
    boolean delete(String hash);

    /**
     * Deletes the expired tokens of the given user, and all its tokens of the given type. OmniSecurity calls this before it persists a new token, and with a
     * type by {@link SecurityAuthenticator#forgetRememberMe(SecurityUser)}, by {@link SecurityAuthenticator#sendMagicLink(String)}, by
     * {@link SecurityAuthenticator#sendEmailVerification(String)}, and when a {@link SecurityTokenType#REMEMBER_ME_ROTATED} token is used after its grace
     * period.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param user The user.
     * @param type The type of which all tokens are deleted, or {@code null} to delete only the expired tokens.
     */
    void deleteStale(U user, SecurityTokenType type);

}
