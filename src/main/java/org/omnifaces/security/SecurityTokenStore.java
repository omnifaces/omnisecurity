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
 * Stores tokens. Must be a CDI bean, when the application uses a feature which needs tokens, such as remember me. OmniSecurity generates the tokens: the store
 * only ever sees their hashes.
 * <p>
 * The recommended token table is documented in {@link SecurityToken}.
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
     * Deletes the token with the given hash, e.g. on logout.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param hash The hash of the token.
     */
    void delete(String hash);

    /**
     * Deletes the expired tokens of the given user, and all its tokens of the given type. OmniSecurity calls this before it persists a new token, and with a
     * type by {@link SecurityAuthenticator#forgetRememberMe(SecurityUser)}.
     * <p>
     * See the token table recommended in {@link SecurityToken}.
     *
     * @param user The user.
     * @param type The type of which all tokens are deleted, or {@code null} to delete only the expired tokens.
     */
    void deleteStale(U user, SecurityTokenType type);

}
