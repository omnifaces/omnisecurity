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
package org.omnifaces.security.test.unverifiedlogin;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

@ApplicationScoped
public class TestUsers {

    public static final String UNVERIFIED = "unverified@example.com";
    public static final String MFA_REQUIRED = "mfarequired@example.com";
    public static final String PASSWORD = "secret";

    void create(@Observes @Initialized(ApplicationScoped.class) Object event, UserService userService, SecurityPasswords passwords) {
        userService.create(UNVERIFIED, false, passwords.hash(PASSWORD));
        userService.create(MFA_REQUIRED, false, passwords.hash(PASSWORD), User.MFA_GROUP);
    }

}
