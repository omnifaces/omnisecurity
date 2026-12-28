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
package org.omnifaces.security.test.currentuser;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.ExternalLoginService;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * Creates the users of the current user tests when the application starts.
 */
@ApplicationScoped
public class TestUsers {

    static final String ALICE = "alice@example.com";
    static final String ADMIN = "admin@example.com";
    static final String MFA = "mfa@example.com";
    static final String NO_PASSWORD = "nopassword@example.com";
    static final String UNVERIFIED = "unverified@example.com";
    static final String CHANGING = "changing@example.com";
    static final String PASSWORD = "correct horse battery staple";

    void create(
        @Observes @Initialized(ApplicationScoped.class) Object event, UserService userService, ExternalLoginService externalLoginService,
        SecurityPasswords passwords
    )
    {
        externalLoginService.linkExternalLogin(userService.create(ALICE, passwords.hash(PASSWORD)), TestConfig.PROVIDER, "subject");
        userService.create(CHANGING, passwords.hash(PASSWORD));
        userService.create(NO_PASSWORD, null);
        userService.create(UNVERIFIED, false, passwords.hash(PASSWORD));
        userService.create(ADMIN, passwords.hash(PASSWORD), User.ADMIN_GROUP);
        userService.createTotpSecret(userService.create(MFA, passwords.hash(PASSWORD)), "secret", 1);
    }

}
