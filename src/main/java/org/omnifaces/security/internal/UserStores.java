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

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.AmbiguousResolutionException;
import jakarta.enterprise.inject.Instance;
import jakarta.enterprise.inject.UnsatisfiedResolutionException;
import jakarta.inject.Inject;

import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Looks up the {@link SecurityUserStore} of the application on first use, so that an application which does not use it deploys without one, and keeps it, so
 * that a {@code @Dependent} one is created once.
 */
@ApplicationScoped
public class UserStores {

    @Inject
    private Instance<SecurityUserStore<?>> userStores;

    @Inject
    private TokenStores tokenStores;

    @SuppressWarnings("unchecked")
    private final FirstUse<SecurityUserStore<SecurityUser>> userStore = new FirstUse<>(() -> (SecurityUserStore<SecurityUser>) userStores.get());

    /**
     * Returns the {@link SecurityUserStore} of the application.
     *
     * @return The {@link SecurityUserStore} of the application.
     * @throws UnsatisfiedResolutionException When the application has none.
     * @throws AmbiguousResolutionException When the application has more than one.
     */
    public SecurityUserStore<SecurityUser> get() {
        return userStore.get();
    }

    /**
     * Returns the user with the given email, see {@link SecurityUserStore#normalizeEmail(String)}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @return The user with the given email, if any.
     */
    public Optional<SecurityUser> findByEmail(String email) {
        return get().findByEmail(SecurityUserStore.normalizeEmail(email));
    }

    /**
     * Returns whether a user has the given email, also one whom {@link #findByEmail(String)} hides, see {@link SecurityUserStore#isEmailInUse(String)}, or it
     * is reserved for a user who changed it, see {@link EmailChanges}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @return Whether a user has the given email, or it is reserved.
     */
    boolean isEmailInUse(String email) {
        var normalized = SecurityUserStore.normalizeEmail(email);
        return get().isEmailInUse(normalized) || tokenStores.find().filter(tokenStore -> EmailChanges.isReserved(tokenStore, normalized)).isPresent();
    }

}
