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

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.omnifaces.security.internal.PasswordHashing;
import org.omnifaces.security.internal.PasswordRules;

/**
 * Hashes passwords the way OmniSecurity verifies them on login: normalized to NFC, by the {@link SecurityPasswordHasher} of the application, else by PBKDF2
 * with the {@link SecurityConfig#passwordHashIterations()}.
 */
@ApplicationScoped
public class SecurityPasswords {

    @Inject
    private PasswordHashing passwordHashing;

    /**
     * Creates the bean. CDI creates it: inject it rather than create it.
     */
    public SecurityPasswords() {
    }

    /**
     * Returns a new hash of the given password. Use it to store a password, e.g. on sign-up: store the hash, so that {@link SecurityUser#getPasswordHash()}
     * returns it. A logged-in user changes the password by {@link SecurityAuthenticator#changePassword(String, String)}; when the application changes the hash
     * by itself, it also calls {@link SecurityAuthenticator#revokeLogins(SecurityUser)}. Never pass the hash to
     * {@link SecurityAuthenticator#login(String, String)}: that takes the password as the user typed it.
     *
     * @param password The password as the user typed it.
     * @return A new hash of the given password.
     * @throws IllegalArgumentException When the password is {@code null}, empty, or longer than 1,024 {@code char}s. {@link SecurePassword} refuses such a
     * password, except {@code null}, which {@code NotNull} refuses.
     */
    public String hash(String password) {
        PasswordRules.requireNew(password);
        return passwordHashing.hash(password);
    }

}
