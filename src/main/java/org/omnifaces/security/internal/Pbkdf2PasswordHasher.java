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

import java.util.Map;

import jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash;

import org.omnifaces.security.SecurityPasswordHasher;

/**
 * Hashes by the built-in {@link Pbkdf2PasswordHash}, whose hashes have the format {@code algorithm:iterations:salt:hash}.
 */
final class Pbkdf2PasswordHasher implements SecurityPasswordHasher {

    private static final String ITERATIONS = "Pbkdf2PasswordHash.Iterations";
    private static final String SEPARATOR = ":";
    private static final int ITERATIONS_INDEX = 1;

    private final Pbkdf2PasswordHash passwordHash;
    private final int iterations;

    Pbkdf2PasswordHasher(Pbkdf2PasswordHash passwordHash, int iterations) {
        passwordHash.initialize(Map.of(ITERATIONS, String.valueOf(iterations)));
        this.passwordHash = passwordHash;
        this.iterations = iterations;
    }

    @Override
    public String hash(String password) {
        return passwordHash.generate(password.toCharArray());
    }

    @Override
    public boolean verify(String password, String hash) {
        return passwordHash.verify(password.toCharArray(), hash);
    }

    @Override
    public boolean needsRehash(String hash) {
        var parts = hash.split(SEPARATOR);

        try {
            return parts.length <= ITERATIONS_INDEX || Integer.parseInt(parts[ITERATIONS_INDEX]) < iterations;
        }
        catch (NumberFormatException e) {
            return true;
        }
    }

}
