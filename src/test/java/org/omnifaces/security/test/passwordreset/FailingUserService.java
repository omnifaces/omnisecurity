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
package org.omnifaces.security.test.passwordreset;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;

import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * The user service of the test app, whose {@link #updatePasswordHash(User, String)} fails on demand, by itself or by its commit.
 */
@Alternative
@Priority(1)
@ApplicationScoped
public class FailingUserService extends UserService {

    public static final String FAILURE = "The user store is down.";

    private volatile boolean failing;
    private volatile boolean uncommittable;

    public void setFailing(boolean failing) {
        this.failing = failing;
    }

    public void setUncommittable(boolean uncommittable) {
        this.uncommittable = uncommittable;
    }

    @Override
    public void updatePasswordHash(User user, String passwordHash) {
        if (failing) {
            throw new IllegalStateException(FAILURE);
        }

        super.updatePasswordHash(user, passwordHash);

        if (uncommittable) {
            create(user.getEmail(), passwordHash); // The unique constraint refuses it when the transaction commits.
        }
    }

}
