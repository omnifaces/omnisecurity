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
 * Looks up the {@link SecurityTokenStore} of the application on use, so that an application which needs no tokens deploys without one.
 */
@ApplicationScoped
public class TokenStores {

    private static final String MISSING = "Remember me needs a CDI bean which implements SecurityTokenStore.";

    @Inject
    private Instance<SecurityTokenStore<?>> tokenStore;

    /**
     * Returns the {@link SecurityTokenStore} of the application, if any.
     *
     * @return The {@link SecurityTokenStore} of the application, if any.
     * @throws AmbiguousResolutionException When the application has more than one.
     */
    @SuppressWarnings("unchecked")
    public Optional<SecurityTokenStore<SecurityUser>> find() {
        return tokenStore.isUnsatisfied() ? Optional.empty() : Optional.of((SecurityTokenStore<SecurityUser>) tokenStore.get());
    }

    /**
     * Returns the {@link SecurityTokenStore} of the application.
     *
     * @return The {@link SecurityTokenStore} of the application.
     * @throws IllegalStateException When the application has none.
     */
    public SecurityTokenStore<SecurityUser> get() {
        return find().orElseThrow(() -> new IllegalStateException(MISSING));
    }

    /**
     * Checks that the application has a {@link SecurityTokenStore}.
     *
     * @throws IllegalStateException When the application has none.
     */
    public void require() {
        get();
    }

}
