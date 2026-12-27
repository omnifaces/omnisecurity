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
import jakarta.inject.Inject;

import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityUser;

/**
 * Looks up the {@link SecurityTokenStore} of the application on first use, so that an application which needs no tokens deploys without one, and keeps it, so
 * that a {@code @Dependent} one is created once.
 */
@ApplicationScoped
public class TokenStores {

    private static final String MISSING = "Remember me, email verification links, password reset links, email change links, magic links and MFA need a"
        + " CDI bean which implements SecurityTokenStore.";

    @Inject
    private Instance<SecurityTokenStore<?>> tokenStores;

    @SuppressWarnings("unchecked")
    private final FirstUse<Optional<SecurityTokenStore<SecurityUser>>> tokenStore = new FirstUse<>(
        () -> tokenStores.isUnsatisfied() ? Optional.empty() : Optional.of((SecurityTokenStore<SecurityUser>) tokenStores.get())
    );

    /**
     * Returns the {@link SecurityTokenStore} of the application, if any.
     *
     * @return The {@link SecurityTokenStore} of the application, if any.
     * @throws AmbiguousResolutionException When the application has more than one.
     */
    public Optional<SecurityTokenStore<SecurityUser>> find() {
        return tokenStore.get();
    }

    /**
     * Returns the {@link SecurityTokenStore} of the application.
     *
     * @return The {@link SecurityTokenStore} of the application.
     * @throws IllegalStateException When the application has none.
     * @throws AmbiguousResolutionException When the application has more than one.
     */
    public SecurityTokenStore<SecurityUser> get() {
        return find().orElseThrow(() -> new IllegalStateException(MISSING));
    }

    /**
     * Checks that the application has a {@link SecurityTokenStore}.
     *
     * @throws IllegalStateException When the application has none.
     * @throws AmbiguousResolutionException When the application has more than one.
     */
    public void require() {
        get();
    }

}
