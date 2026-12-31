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
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;
import jakarta.security.enterprise.identitystore.Pbkdf2PasswordHash;

import org.omnifaces.security.test.app.UserService;

/**
 * Creates users whose hashes come from a former hasher, when the application starts.
 */
@ApplicationScoped
public class TestUsers {

    static final String FORMER = "former@example.com";
    static final String LEGACY = "legacy@example.com";
    static final String PASSWORD = "secret";
    static final String UNSTORABLE = "unstorable@example.com";
    static final String LONG_PASSWORD = "x".repeat(300);

    void create(@Observes @Initialized(ApplicationScoped.class) Object event, UserService userService, Pbkdf2PasswordHash pbkdf2) {
        userService.create(LEGACY, pbkdf2.generate(PASSWORD.toCharArray()));
        userService.create(FORMER, TestPasswordHasher.former(PASSWORD));
        userService.create(UNSTORABLE, TestPasswordHasher.former(LONG_PASSWORD));
    }

}
