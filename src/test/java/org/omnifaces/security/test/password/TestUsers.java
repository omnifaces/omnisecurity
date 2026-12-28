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
package org.omnifaces.security.test.password;

import java.util.Map;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;
import jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates the users of the password tests when the application starts.
 */
@ApplicationScoped
public class TestUsers {

    public static final String ALICE = "alice@example.com";
    public static final String ADMIN = "admin@example.com";
    public static final String LEGACY = "legacy@example.com";
    public static final String NO_PASSWORD = "nopassword@example.com";
    public static final String PASSWORD = "correct horse battery staple";
    public static final String ACCENTED = "accented@example.com";
    public static final String ACCENTED_PASSWORD = "caf\u00e9 \u043f\u0430\u0440\u043e\u043b\u044c \u20ac";
    public static final String LEGACY_ITERATIONS = "2048";

    void create(
        @Observes @Initialized(ApplicationScoped.class) Object event, UserService userService, SecurityPasswords passwords,
        Pbkdf2PasswordHash legacyPasswordHash
    )
    {
        userService.create(ALICE, passwords.hash(PASSWORD));
        userService.create(ADMIN, passwords.hash(PASSWORD), User.ADMIN_GROUP);
        userService.create(NO_PASSWORD, null);
        userService.create(ACCENTED, passwords.hash(ACCENTED_PASSWORD));
        legacyPasswordHash.initialize(Map.of("Pbkdf2PasswordHash.Iterations", LEGACY_ITERATIONS));
        userService.create(LEGACY, legacyPasswordHash.generate(PASSWORD.toCharArray()));
    }

}
