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
 * Hashes and verifies passwords. Optional: without a CDI bean of this type in the application, OmniSecurity hashes with PBKDF2 by the built-in
 * {@code Pbkdf2PasswordHash} of Jakarta Security, with {@link SecurityConfig#passwordHashIterations()} iterations.
 * <p>
 * An application which prefers e.g. Argon2id implements this as a CDI bean. The JDK has no Argon2, so it needs a library, e.g. Bouncy Castle:
 *
 * <pre>
 * &#64;ApplicationScoped
 * public class Argon2PasswordHasher implements SecurityPasswordHasher {
 *
 *     private static final int SALT_BYTES = 16;
 *     private static final int HASH_BYTES = 32;
 *     private static final int MEMORY_KB = 19456;
 *     private static final int ITERATIONS = 2;
 *     private static final int PARALLELISM = 1;
 *     private static final String PREFIX = "$argon2id$v=19$m=" + MEMORY_KB + ",t=" + ITERATIONS + ",p=" + PARALLELISM + "$";
 *     private static final Pattern FORMAT = Pattern.compile("\\$argon2id\\$v=19\\$m=(\\d+),t=(\\d+),p=(\\d+)\\$([^$]+)\\$([^$]+)");
 *     private static final SecureRandom RANDOM = new SecureRandom();
 *
 *     &#64;Override
 *     public String hash(String password) {
 *         var salt = new byte[SALT_BYTES];
 *         RANDOM.nextBytes(salt);
 *         return PREFIX + encode(salt) + "$" + encode(argon2(password, salt, MEMORY_KB, ITERATIONS, PARALLELISM));
 *     }
 *
 *     &#64;Override
 *     public boolean verify(String password, String hash) {
 *         var parts = FORMAT.matcher(hash);
 *
 *         if (!parts.matches()) {
 *             throw new IllegalArgumentException("Not an Argon2id hash.");
 *         }
 *
 *         var memory = Integer.parseInt(parts.group(1));
 *         var iterations = Integer.parseInt(parts.group(2));
 *         var parallelism = Integer.parseInt(parts.group(3));
 *         return MessageDigest.isEqual(argon2(password, decode(parts.group(4)), memory, iterations, parallelism), decode(parts.group(5)));
 *     }
 *
 *     &#64;Override
 *     public boolean needsRehash(String hash) {
 *         return !hash.startsWith(PREFIX);
 *     }
 *
 *     private static byte[] argon2(String password, byte[] salt, int memory, int iterations, int parallelism) {
 *         var parameters = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
 *             .withSalt(salt)
 *             .withMemoryAsKB(memory)
 *             .withIterations(iterations)
 *             .withParallelism(parallelism)
 *             .build();
 *         var generator = new Argon2BytesGenerator();
 *         generator.init(parameters);
 *         var hash = new byte[HASH_BYTES];
 *         generator.generateBytes(password.toCharArray(), hash);
 *         return hash;
 *     }
 *
 *     // encode() and decode() are Base64 without padding.
 * }
 * </pre>
 * <p>
 * The hash holds its own memory, iterations and parallelism, so that a hash still verifies after you raise them, and is then replaced on the next successful
 * login.
 * <p>
 * A switch from another hasher must keep verifying the hashes of that one: let {@link #verify(String, String)} delegate by the format of the hash, and let
 * {@link #needsRehash(String)} return {@code true} for it. OmniSecurity then replaces such a hash on the next successful login. Until then, a login on such an
 * account costs the old format plus the current one, which tells by the response time that the account exists: so replace the hashes of accounts which do not
 * log in soon, e.g. by a password reset.
 * <p>
 * OmniSecurity passes every password normalized to NFC. A hash which another system made of a password typed with decomposed characters, without normalizing
 * it, then no longer matches: such a user recovers by a password reset.
 */
public interface SecurityPasswordHasher {

    /**
     * Returns a new hash of the given password, with a new random salt.
     *
     * @param password The password, normalized to NFC.
     * @return A new hash of the given password, at most 255 characters.
     */
    String hash(String password);

    /**
     * Returns whether the given password matches the given hash. It must take about as long for a mismatch as for a match.
     *
     * @param password The password, normalized to NFC.
     * @param hash A hash as returned by {@link #hash(String)}.
     * @return Whether the given password matches the given hash.
     * @throws IllegalArgumentException When the hash is not in a format which this hasher can read. OmniSecurity takes any exception as a mismatch.
     */
    boolean verify(String password, String hash);

    /**
     * Returns whether the given hash is outdated, e.g. made with fewer iterations or another algorithm than {@link #hash(String)} uses now. After a successful
     * login, OmniSecurity then hashes the password again and passes it to {@link SecurityUserStore#replacePasswordHash(SecurityUser, String, String)}. The
     * default returns {@code false}.
     *
     * @param hash A hash which {@link #verify(String, String)} read without exception, whether the password matched or not.
     * @return Whether the given hash is outdated.
     */
    default boolean needsRehash(String hash) {
        return false;
    }

}
