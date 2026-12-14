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
package org.omnifaces.security.test.magiclink;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates the users of the tests at startup.
 */
@ApplicationScoped
public class TestUsers {

    public static final String ALICE = "alice@example.com";
    public static final String BOB = "bob@example.com";
    public static final String CAROL = "carol@example.com";
    public static final String DAVE = "dave@example.com";
    public static final String PASSWORD = "secret";
    public static final String ROLE = "USER";

    void create(@Observes @Initialized(ApplicationScoped.class) Object event, UserService userService, SecurityPasswords passwords) {
        userService.create(ALICE, passwords.hash(PASSWORD), ROLE);
        userService.create(BOB, passwords.hash(PASSWORD), ROLE);
        userService.create(CAROL, passwords.hash(PASSWORD), ROLE);
        userService.create(DAVE, passwords.hash(PASSWORD), ROLE);
    }

}
