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
package org.omnifaces.security.test.accountdeletion;

import java.util.Optional;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;

import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * The user service of the test app, which marks a user of the group {@link #KEPT} as deleted, hides it, and tells that its email is in use. It deletes any
 * other user.
 */
@Alternative
@Priority(1)
@ApplicationScoped
public class MarkingUserService extends UserService {

    static final String KEPT = "KEPT";

    private static final String DELETED = "DELETED";

    @Override
    public Optional<User> findByCallerUniqueId(String callerUniqueId) {
        return super.findByCallerUniqueId(callerUniqueId).filter(MarkingUserService::isVisible);
    }

    @Override
    public Optional<User> findByEmail(String email) {
        return super.findByEmail(email).filter(MarkingUserService::isVisible);
    }

    @Override
    public boolean isEmailInUse(String email) {
        return super.findByEmail(email).isPresent();
    }

    @Override
    public void deleteUser(User user) {
        if (user.getCallerGroups().contains(KEPT)) {
            addGroup(user.getEmail(), DELETED);
        }
        else {
            super.deleteUser(user);
        }
    }

    private static boolean isVisible(User user) {
        return !user.getCallerGroups().contains(DELETED);
    }

}
