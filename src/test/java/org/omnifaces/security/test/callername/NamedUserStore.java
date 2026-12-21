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
package org.omnifaces.security.test.callername;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.context.Initialized;
import jakarta.enterprise.event.Observes;

import org.omnifaces.security.SecurityPasswords;
import org.omnifaces.security.SecurityUserStore;

/**
 * Keeps the {@link NamedUser}s in memory, by ID.
 */
@ApplicationScoped
public class NamedUserStore implements SecurityUserStore<NamedUser> {

    public static final String ID = "user-1";
    public static final String EMAIL = "someone@example.com";
    public static final String PASSWORD = "secret";

    private final Map<String, NamedUser> users = new ConcurrentHashMap<>();

    void create(@Observes @Initialized(ApplicationScoped.class) Object event, SecurityPasswords passwords) {
        users.put(ID, new NamedUser(ID, EMAIL, passwords.hash(PASSWORD)));
    }

    @Override
    public Optional<NamedUser> findByCallerName(String callerName) {
        return Optional.ofNullable(users.get(callerName));
    }

    @Override
    public Optional<NamedUser> findByEmail(String email) {
        return users.values().stream().filter(user -> user.email().equals(email)).findFirst();
    }

    @Override
    public void updatePasswordHash(NamedUser user, String passwordHash) {
        users.put(user.id(), new NamedUser(user.id(), user.email(), passwordHash));
    }

    @Override
    public boolean replacePasswordHash(NamedUser user, String currentHash, String newHash) {
        return users.replace(user.id(), new NamedUser(user.id(), user.email(), currentHash), new NamedUser(user.id(), user.email(), newHash));
    }

    @Override
    public boolean markEmailVerified(NamedUser user) {
        throw new UnsupportedOperationException();
    }

}
