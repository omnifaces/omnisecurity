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
package org.omnifaces.security.test.dependentstores;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.Dependent;

import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

@Dependent
public class DependentUserStore implements SecurityUserStore<SecurityUser> {

    static final AtomicInteger CREATED = new AtomicInteger();

    @PostConstruct
    void create() {
        CREATED.incrementAndGet();
    }

    @Override
    public Optional<SecurityUser> findByCallerUniqueId(String callerUniqueId) {
        return Optional.empty();
    }

    @Override
    public Optional<SecurityUser> findByEmail(String email) {
        return Optional.empty();
    }

    @Override
    public void updatePasswordHash(SecurityUser user, String passwordHash) {
        throw new UnsupportedOperationException();
    }

    @Override
    public boolean replacePasswordHash(SecurityUser user, String currentHash, String newHash) {
        throw new UnsupportedOperationException();
    }

    @Override
    public boolean markEmailVerified(SecurityUser user) {
        throw new UnsupportedOperationException();
    }

}
