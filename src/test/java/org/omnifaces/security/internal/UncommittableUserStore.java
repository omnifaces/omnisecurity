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
package org.omnifaces.security.internal;

import java.util.Optional;
import java.util.concurrent.TimeoutException;

import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * A user store whose every call fails by a checked exception which it does not declare, as a transaction interceptor can throw when the commit fails.
 */
class UncommittableUserStore implements SecurityUserStore<SecurityUser> {

    @Override
    public Optional<SecurityUser> findByCallerUniqueId(String callerUniqueId) {
        failToCommit();
        return Optional.empty();
    }

    @Override
    public Optional<SecurityUser> findByEmail(String email) {
        failToCommit();
        return Optional.empty();
    }

    @Override
    public void updatePasswordHash(SecurityUser user, String passwordHash) {
        failToCommit();
    }

    @Override
    public boolean replacePasswordHash(SecurityUser user, String currentHash, String newHash) {
        failToCommit();
        return false;
    }

    @Override
    public boolean markEmailVerified(SecurityUser user) {
        failToCommit();
        return false;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void failToCommit() {
        Stubs.<RuntimeException>throwUndeclared(new TimeoutException());
    }

}
