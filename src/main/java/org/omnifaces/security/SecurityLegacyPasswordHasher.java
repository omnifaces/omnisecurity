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

/**
 * Verifies the password hashes which a former system or algorithm made, so that existing users can log in with their existing passwords. Optional: implement it
 * as a CDI bean, one for each legacy format. New hashes come from the {@link SecurityPasswordHasher} of the application, else from the built-in PBKDF2.
 * <p>
 * OmniSecurity asks each of these beans first whether it {@link #supports(String)} the stored hash. A successful login by a legacy hash replaces it by a new
 * one, by {@link SecurityUserStore#replacePasswordHash(SecurityUser, String, String)}. Remove the bean once no legacy hash is left.
 * <p>
 * For example, an application which switches from the built-in PBKDF2 to a {@link SecurityPasswordHasher} of its own:
 *
 * <pre>
 * &#64;ApplicationScoped
 * public class YourPbkdf2LegacyPasswordHasher implements SecurityLegacyPasswordHasher {
 *
 *     &#64;Inject
 *     private Pbkdf2PasswordHash pbkdf2; // Of Jakarta Security.
 *
 *     &#64;Override
 *     public boolean supports(String hash) {
 *         return hash.startsWith("PBKDF2With");
 *     }
 *
 *     &#64;Override
 *     public boolean verify(String password, String hash) {
 *         return pbkdf2.verify(password.toCharArray(), hash);
 *     }
 *
 * }
 * </pre>
 * <p>
 * Until a hash is replaced, a login on that account costs the legacy format plus the current one, which tells by the response time that the account exists.
 * Also, a weak legacy hash stays quick to guess for whoever steals it. So let the users who do not log in soon set a new password, e.g. by a password reset.
 * <p>
 * OmniSecurity passes every password normalized to NFC. A hash which another system made of a password typed with decomposed characters, without normalizing
 * it, does not match: such a user recovers by a password reset.
 */
public interface SecurityLegacyPasswordHasher {

    /**
     * Returns whether the given hash has the legacy format of this hasher. It must return {@code false} for a hash which the current hasher makes, else every
     * login replaces the hash again. It gets every stored hash, also those of other formats, and must not throw an exception: that refuses the login.
     *
     * @param hash The stored hash, never {@code null}.
     * @return Whether the given hash has the legacy format of this hasher.
     */
    boolean supports(String hash);

    /**
     * Returns whether the given password matches the given hash. It must take about as long for a mismatch as for a match, so compare by
     * {@link java.security.MessageDigest#isEqual(byte[], byte[])}. OmniSecurity takes any exception as a mismatch.
     *
     * @param password The password, normalized to NFC.
     * @param hash A hash which this hasher {@link #supports(String)}.
     * @return Whether the given password matches the given hash.
     */
    boolean verify(String password, String hash);

}
