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
package org.omnifaces.security.test.emailverification;

import java.util.Optional;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;

import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * The user service of the test app, which hides the users of the group {@link #BLOCKED}, and tells that their email is in use.
 */
@Alternative
@Priority(1)
@ApplicationScoped
public class BlockingUserService extends UserService {

    public static final String BLOCKED = "BLOCKED";

    @Override
    public Optional<User> findByEmail(String email) {
        return super.findByEmail(email).filter(user -> !user.getCallerGroups().contains(BLOCKED));
    }

    @Override
    public boolean isEmailInUse(String email) {
        return super.findByEmail(email).isPresent();
    }

}
