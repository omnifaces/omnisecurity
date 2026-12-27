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
package org.omnifaces.security.test.nologinfailures.stores;

import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;

import org.omnifaces.security.SecurityUserStore;

/**
 * A store which has everything to count login failures.
 */
@ApplicationScoped
public class CountingUserStore implements SecurityUserStore<CountingUser> {

    @Override
    public Optional<CountingUser> findByCallerUniqueId(String callerUniqueId) {
        return Optional.empty();
    }

    @Override
    public Optional<CountingUser> findByEmail(String email) {
        return Optional.empty();
    }

    @Override
    public boolean replacePasswordHash(CountingUser user, String currentHash, String newHash) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void addLoginFailure(CountingUser user) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void resetLoginFailures(CountingUser user) {
        throw new UnsupportedOperationException();
    }

}
