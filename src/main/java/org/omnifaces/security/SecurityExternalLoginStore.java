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

import java.util.List;
import java.util.Optional;

/**
 * Links the logins by a {@link SecurityOAuthProvider} to the users of the application. Typically implemented by a service of the application, which must be a
 * CDI bean. With {@link SecurityConfig#oauthProviders()} but without such a bean, the application fails to start. OmniSecurity takes it once and keeps it, as a
 * {@link SecurityUserStore}. Each method must commit by itself.
 * <p>
 * The provider and the subject identify a login, never the email: an email can change, or be given to another person.
 * <p>
 * Recommended table:
 * <table>
 * <caption>Columns of the external login table</caption>
 * <tr>
 * <th>Column</th>
 * <th>Type</th>
 * <th>Constraints</th>
 * <th>Purpose</th>
 * </tr>
 * <tr>
 * <td>{@code id}</td>
 * <td>any</td>
 * <td>primary key</td>
 * <td>identity of the row</td>
 * </tr>
 * <tr>
 * <td>{@code user_id}</td>
 * <td>type of the user ID</td>
 * <td>not null, foreign key to the user table of {@link SecurityUser} with {@code ON DELETE CASCADE}, indexed</td>
 * <td>the user to whom the login is linked</td>
 * </tr>
 * <tr>
 * <td>{@code provider}</td>
 * <td>{@code VARCHAR(32)}</td>
 * <td>not null, unique together with {@code subject}</td>
 * <td>{@link SecurityOAuthProvider#name()}</td>
 * </tr>
 * <tr>
 * <td>{@code subject}</td>
 * <td>{@code VARCHAR(255)}</td>
 * <td>not null, unique together with {@code provider}; compared with regard to case, so give it e.g. the collation {@code utf8mb4_bin} on MySQL</td>
 * <td>what identifies the user at the provider; 255 is the longest which OpenID Connect allows</td>
 * </tr>
 * </table>
 * <p>
 * The recommended Jakarta Persistence entity implementation:
 *
 * <pre>
 * &#64;Entity
 * &#64;Table(name = "external_login", uniqueConstraints = &#64;UniqueConstraint(columnNames = { "provider", "subject" }))
 * public class YourExternalLogin {
 *
 *     &#64;Id
 *     &#64;GeneratedValue
 *     private Long id;
 *
 *     &#64;ManyToOne(optional = false)
 *     &#64;JoinColumn(
 *         name = "user_id", foreignKey = &#64;ForeignKey(
 *             name = "fk_externallogin_user", foreignKeyDefinition = "FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE"
 *         )
 *     )
 *     private YourUser user;
 *
 *     &#64;Column(nullable = false, length = 32)
 *     private String provider;
 *
 *     &#64;Column(nullable = false, length = 255)
 *     private String subject;
 *
 *     // Constructors.
 * }
 * </pre>
 * <p>
 * The javadoc of {@link SecurityToken} tells more about the foreign key.
 * <p>
 * The recommended Jakarta Persistence service implementation:
 *
 * <pre>
 * &#64;ApplicationScoped
 * &#64;Transactional
 * public class YourExternalLoginService implements SecurityExternalLoginStore&lt;YourUser&gt; {
 *
 *     &#64;PersistenceContext
 *     private EntityManager entityManager;
 *
 *     &#64;Override
 *     public Optional&lt;YourUser&gt; findByExternalLogin(String provider, String subject) {
 *         return entityManager.createQuery("SELECT l.user FROM YourExternalLogin l WHERE l.provider = :provider AND l.subject = :subject", YourUser.class)
 *             .setParameter("provider", provider)
 *             .setParameter("subject", subject)
 *             .getResultStream()
 *             .findFirst();
 *     }
 *
 *     &#64;Override
 *     public void linkExternalLogin(YourUser user, String provider, String subject) {
 *         entityManager.persist(new YourExternalLogin(entityManager.getReference(YourUser.class, user.getId()), provider, subject));
 *     }
 *
 *     &#64;Override
 *     public List&lt;String&gt; findProviders(YourUser user) {
 *         return entityManager.createQuery("SELECT DISTINCT l.provider FROM YourExternalLogin l WHERE l.user.id = :userId ORDER BY l.provider", String.class)
 *             .setParameter("userId", user.getId())
 *             .getResultList();
 *     }
 *
 *     &#64;Override
 *     public void unlinkExternalLogin(YourUser user, String provider) {
 *         entityManager.createQuery("DELETE FROM YourExternalLogin l WHERE l.user.id = :userId AND l.provider = :provider")
 *             .setParameter("userId", user.getId())
 *             .setParameter("provider", provider)
 *             .executeUpdate();
 *     }
 *
 *     // Only for sign-up by a provider.
 *
 *     &#64;Override
 *     public Optional&lt;YourUser&gt; createUser(String provider, SecurityOAuthUser login) {
 *         var user = new YourUser(login.email());
 *         user.setEmailVerified(login.emailVerified());
 *         entityManager.persist(user);
 *         entityManager.persist(new YourExternalLogin(user, provider, login.subject()));
 *         return Optional.of(user);
 *     }
 *
 * }
 * </pre>
 *
 * @param <U> The user type.
 */
public interface SecurityExternalLoginStore<U extends SecurityUser> {

    /**
     * Returns the user to whom the given login is linked. The subject must match with regard to case.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param subject What identifies the user at the provider.
     * @return The user to whom the given login is linked, if any.
     */
    Optional<U> findByExternalLogin(String provider, String subject);

    /**
     * Links the given login to the given user. It must throw when the login is linked already, e.g. by a unique constraint: when two requests link it at the
     * same time, OmniSecurity then looks up to whom it is linked.
     * <p>
     * When using Jakarta Persistence, do not {@code merge} the given user: it may be stale, see {@link SecurityUserStore}. Refer to it by {@code getReference},
     * as above.
     *
     * @param user The user.
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param subject What identifies the user at the provider: at most 255 characters.
     */
    void linkExternalLogin(U user, String provider, String subject);

    /**
     * Returns the providers whose logins are linked to the given user, each once, e.g. for an account page.
     *
     * @param user The user.
     * @return The names of the providers whose logins are linked to the given user, see {@link SecurityOAuthProvider#name()}.
     */
    List<String> findProviders(U user);

    /**
     * Unlinks all logins by the given provider from the given user. OmniSecurity also calls it for each provider of a user who resets the password or undoes an
     * email change: whoever linked these logins need not be the one who controls the email.
     *
     * @param user The user.
     * @param provider The {@link SecurityOAuthProvider#name()}.
     */
    void unlinkExternalLogin(U user, String provider);

    /**
     * Creates a user with the email of the given login, without password, and links the given login to it, in one transaction. OmniSecurity calls it when the
     * login is linked to no user, and no user has the email by {@link SecurityUserStore#isEmailInUse(String)}. It must throw when the login is linked already,
     * as {@link #linkExternalLogin(SecurityUser, String, String)}, or when the email is in use. The default returns empty: a provider then only logs in users
     * who exist already.
     *
     * @param provider The {@link SecurityOAuthProvider#name()}.
     * @param login The user as the provider knows it. Its email is lower cased; the user can change it at some providers, so never take it as proof of who the
     * user is. Store it as is. When {@link SecurityUserStore#findByEmail(String)} normalizes further, e.g. drops a {@code +tag}, store that form too, in a
     * unique column of its own. Store {@link SecurityOAuthUser#emailVerified()}, so that {@link SecurityUser#isEmailVerified()} returns it: when {@code false},
     * OmniSecurity sends an email verification link, see {@link SecurityConfig#emailVerificationRequired()}.
     * @return The created user, or empty when this user may not sign up.
     */
    default Optional<U> createUser(String provider, SecurityOAuthUser login) {
        return Optional.empty();
    }

}
