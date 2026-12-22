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

import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.Dependent;

import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;

@Dependent
public class DependentTokenStore implements SecurityTokenStore<SecurityUser> {

    static final AtomicInteger CREATED = new AtomicInteger();

    @PostConstruct
    void create() {
        CREATED.incrementAndGet();
    }

    @Override
    public void persist(SecurityUser user, String hash, SecurityTokenType type, Instant expires) {
        throw new UnsupportedOperationException();
    }

    @Override
    public Optional<? extends SecurityToken<SecurityUser>> find(String hash, SecurityTokenType type) {
        return Optional.empty();
    }

    @Override
    public boolean update(String hash, SecurityTokenType type, Instant expires) {
        return false;
    }

    @Override
    public boolean delete(String hash) {
        return false;
    }

    @Override
    public void deleteStale(SecurityUser user, SecurityTokenType type) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void deleteOthers(SecurityUser user, SecurityTokenType type, String hash) {
        throw new UnsupportedOperationException();
    }

}
