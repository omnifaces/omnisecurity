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
 * A store which counts login failures, for a user which does not return them.
 */
@ApplicationScoped
public class StoreOfUserWithoutCount implements SecurityUserStore<StubUser> {

    @Override
    public Optional<StubUser> findByCallerUniqueId(String callerUniqueId) {
        return Optional.empty();
    }

    @Override
    public Optional<StubUser> findByEmail(String email) {
        return Optional.empty();
    }

    @Override
    public boolean replacePasswordHash(StubUser user, String currentHash, String newHash) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void addLoginFailure(StubUser user) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void resetLoginFailures(StubUser user) {
        throw new UnsupportedOperationException();
    }

}
