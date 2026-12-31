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

import static java.util.logging.Level.WARNING;

import java.util.List;
import java.util.logging.Logger;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash;

import org.omnifaces.security.SecurityLegacyPasswordHasher;
import org.omnifaces.security.SecurityPasswordHasher;

/**
 * Hashes and verifies passwords by the {@link SecurityPasswordHasher} of the application, else by PBKDF2, and verifies legacy hashes by each
 * {@link SecurityLegacyPasswordHasher} of the application. It normalizes each password to NFC first, see {@link PasswordRules#normalize(String)}.
 */
@ApplicationScoped
public class PasswordHashing {

    private static final Logger logger = Logger.getLogger(PasswordHashing.class.getName());

    private static final String DUMMY_PASSWORD = "dummy";

    /**
     * The outcome of {@link PasswordHashing#verify(String, String)}.
     */
    enum Verification {

        /** The password does not match, or there is no readable hash. */
        MISMATCH,

        /** The password matches. */
        MATCH,

        /** The password matches, and the hash is outdated: hash the password again. */
        MATCH_OUTDATED
    }

    @Inject
    private Instance<SecurityPasswordHasher> applicationHasher;

    @Inject
    private Instance<SecurityLegacyPasswordHasher> applicationLegacyHashers;

    @Inject
    private Pbkdf2PasswordHash pbkdf2PasswordHash;

    private SecurityPasswordHasher hasher;
    private List<SecurityLegacyPasswordHasher> legacyHashers;
    private String dummyHash;

    @PostConstruct
    void init() {
        init(
            applicationHasher.isUnsatisfied()
                ? new Pbkdf2PasswordHasher(pbkdf2PasswordHash, SecuritySettings.current().getPasswordHashIterations())
                : applicationHasher.get(),
            applicationLegacyHashers.stream().toList()
        );
    }

    void init(SecurityPasswordHasher hasher, List<SecurityLegacyPasswordHasher> legacyHashers) {
        this.hasher = hasher;
        this.legacyHashers = legacyHashers;
        dummyHash = hasher.hash(DUMMY_PASSWORD);
    }

    /**
     * Returns a new hash of the given password.
     *
     * @param password The password.
     * @return A new hash of the given password.
     * @throws IllegalArgumentException When the given password {@link PasswordRules#isTooLong(CharSequence)}.
     */
    public String hash(String password) {
        return hasher.hash(PasswordRules.normalize(password));
    }

    private Verification afterDummyVerification(String password, Verification result) {
        hasher.verify(password, dummyHash);
        return result;
    }

    /**
     * Verifies the given password against the given hash. Every call costs at least one verification at the current strength: a missing or unreadable hash is
     * replaced by a dummy hash, and an outdated or legacy hash is followed by one against the dummy hash. So the response time does not tell whether an account
     * exists. A password which {@link PasswordRules#isTooLong(CharSequence)} matches no hash, and costs one verification of a dummy password. An outdated or
     * legacy hash still adds the cost of its own format, see {@link SecurityLegacyPasswordHasher}.
     *
     * @param password The password.
     * @param hash The hash, may be {@code null}.
     * @return The outcome.
     */
    Verification verify(String password, String hash) {
        if (PasswordRules.isTooLong(password)) {
            return afterDummyVerification(DUMMY_PASSWORD, Verification.MISMATCH);
        }

        return verifyNormalized(PasswordRules.normalize(password), hash);
    }

    private Verification verifyNormalized(String password, String hash) {
        if (hash == null) {
            return afterDummyVerification(password, Verification.MISMATCH);
        }

        boolean matches;
        boolean outdated;

        try {
            var legacyHasher = legacyHashers.stream().filter(legacy -> legacy.supports(hash)).findFirst();
            matches = legacyHasher.isPresent() ? legacyHasher.get().verify(password, hash) : hasher.verify(password, hash);
            outdated = legacyHasher.isPresent() || hasher.needsRehash(hash);
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            logger.log(WARNING, "Verifying the password hash failed; taken as a mismatch.", e);
            return afterDummyVerification(password, Verification.MISMATCH);
        }

        if (!outdated) {
            return matches ? Verification.MATCH : Verification.MISMATCH;
        }

        return afterDummyVerification(password, matches ? Verification.MATCH_OUTDATED : Verification.MISMATCH);
    }

}
