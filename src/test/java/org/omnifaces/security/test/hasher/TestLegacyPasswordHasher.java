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
package org.omnifaces.security.test.hasher;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash;

import org.omnifaces.security.SecurityLegacyPasswordHasher;

/**
 * Verifies the PBKDF2 hashes which the application had before {@link TestPasswordHasher}.
 */
@ApplicationScoped
public class TestLegacyPasswordHasher implements SecurityLegacyPasswordHasher {

    private static final String PREFIX = "PBKDF2With";

    @Inject
    private Pbkdf2PasswordHash pbkdf2;

    @Override
    public boolean supports(String hash) {
        return hash.startsWith(PREFIX);
    }

    @Override
    public boolean verify(String password, String hash) {
        return pbkdf2.verify(password.toCharArray(), hash);
    }

}
