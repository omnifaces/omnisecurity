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

/**
 * A stored token. Typically implemented by the token entity. Only the hash of the token is stored, so a leaked database does not leak logins.
 * <p>
 * Recommended table:
 * <table>
 * <caption>Columns of the token table</caption>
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
 * <td>{@link #getUser()}; {@link SecurityTokenStore#deleteStale} and {@link SecurityTokenStore#deleteOthers} delete by it</td>
 * </tr>
 * <tr>
 * <td>{@code hash}</td>
 * <td>{@code VARCHAR(44)}</td>
 * <td>not null, unique</td>
 * <td>Base64 of the SHA-256 of the token, always 44 characters; {@link SecurityTokenStore#find}, {@link SecurityTokenStore#update},
 * {@link SecurityTokenStore#delete} and {@link SecurityTokenStore#deleteOthers} look up by it</td>
 * </tr>
 * <tr>
 * <td>{@code type}</td>
 * <td>{@code VARCHAR(32)}</td>
 * <td>not null</td>
 * <td>name of the {@link SecurityTokenType}; {@link SecurityTokenStore#find}, {@link SecurityTokenStore#update}, {@link SecurityTokenStore#deleteStale} and
 * {@link SecurityTokenStore#deleteOthers} look up by it</td>
 * </tr>
 * <tr>
 * <td>{@code expires}</td>
 * <td>{@code TIMESTAMP}</td>
 * <td>not null</td>
 * <td>{@link #getExpires()}; {@link SecurityTokenStore#find} skips expired tokens; {@link SecurityTokenStore#deleteStale} deletes them</td>
 * </tr>
 * </table>
 * <p>
 * On MySQL and MariaDB, give {@code expires} the type {@code DATETIME}: a recovery code expires after 100 years, and their {@code TIMESTAMP} ends before that.
 * <p>
 * The recommended JPA entity implementation:
 *
 * <pre>
 * &#64;Entity
 * &#64;Table(name = "login_token")
 * public class LoginToken implements SecurityToken&lt;User&gt; {
 *
 *     &#64;Id
 *     &#64;GeneratedValue
 *     private Long id;
 *
 *     &#64;ManyToOne(optional = false)
 *     &#64;JoinColumn(
 *         name = "user_id", foreignKey = &#64;ForeignKey(
 *             name = "fk_logintoken_user", foreignKeyDefinition = "FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE"
 *         )
 *     )
 *     private User user;
 *
 *     &#64;Column(nullable = false, unique = true, length = 44)
 *     private String hash;
 *
 *     &#64;Column(nullable = false, length = 32)
 *     private String type;
 *
 *     &#64;Column(nullable = false)
 *     private Instant expires;
 *
 *     // Constructors, and the getters of the user and the expiry.
 * }
 * </pre>
 * <p>
 * Map {@code type} as {@code String}, not as {@code @Enumerated}: a later version of OmniSecurity may add a {@link SecurityTokenType}, while the DDL which
 * Hibernate generates for an enum allows only the names of today, by a check constraint or a database enum.
 * <p>
 * The {@code ON DELETE CASCADE} comes from {@code foreignKeyDefinition}, which Hibernate and EclipseLink put in the DDL they generate. Give the
 * {@code @ForeignKey} a {@code name}: EclipseLink needs one. EclipseLink ignores {@code options} and OpenJPA ignores {@code foreignKeyDefinition}: on OpenJPA
 * use {@code @org.apache.openjpa.persistence.jdbc.ForeignKey(deleteAction = ForeignKeyAction.CASCADE)} as well. OpenJPA also takes no {@code Instant} as query
 * parameter: there, map {@code expires} as {@code LocalDateTime} in UTC. A schema from migration scripts needs the {@code ON DELETE CASCADE} in those scripts.
 *
 * @param <U> The user type.
 */
public interface SecurityToken<U extends SecurityUser> {

    /**
     * Returns the user this token belongs to.
     *
     * @return The user this token belongs to.
     */
    U getUser();

    /**
     * Returns when this token expires.
     *
     * @return When this token expires.
     */
    Instant getExpires();

}
