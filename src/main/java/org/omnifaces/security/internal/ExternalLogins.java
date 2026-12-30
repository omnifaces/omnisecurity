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

import java.util.List;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;

import org.omnifaces.security.SecurityExternalLoginStore;
import org.omnifaces.security.SecurityOAuthUser;
import org.omnifaces.security.SecurityUser;

/**
 * Finds and links logins by a provider by the {@link SecurityExternalLoginStore} of the application. It looks the store up on first use, so that an application
 * without providers deploys without one, and keeps it, so that a {@code @Dependent} one is created once.
 */
@ApplicationScoped
public class ExternalLogins {

    private static final String MISSING = "@SecurityConfig(oauthProviders) needs a CDI bean which implements SecurityExternalLoginStore.";
    private static final String NOT_LINKED = "SecurityExternalLoginStore#createUser must also link the login to the created user, so that"
        + " SecurityExternalLoginStore#findByExternalLogin returns the user, but it did not. User: %s.";

    @Inject
    private Instance<SecurityExternalLoginStore<?>> stores;

    @Inject
    private TokenStores tokenStores;

    @Inject
    private RememberMeStore rememberMeStore;

    @SuppressWarnings("unchecked")
    private final FirstUse<Optional<SecurityExternalLoginStore<SecurityUser>>> store = new FirstUse<>(
        () -> stores.isUnsatisfied() ? Optional.empty() : Optional.of((SecurityExternalLoginStore<SecurityUser>) stores.get())
    );

    SecurityExternalLoginStore<SecurityUser> get() {
        return store.get().orElseThrow(() -> new IllegalStateException(MISSING));
    }

    /**
     * Checks that the application has a {@link SecurityExternalLoginStore}.
     *
     * @throws IllegalStateException When the application has none.
     */
    void require() {
        get();
    }

    /**
     * Creates a user for the given login by the given provider, when the application lets it sign up. When another request did so at the same time, it returns
     * the user of that one.
     */
    Optional<SecurityUser> createUser(String provider, SecurityOAuthUser login) {
        Optional<SecurityUser> created;

        try {
            created = get().createUser(provider, login);
        }
        catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
            var other = find(provider, login.subject());

            if (other.isEmpty()) {
                throw e;
            }

            return other;
        }

        return created.map(
            user -> find(provider, login.subject()).orElseThrow(() -> new IllegalStateException(String.format(NOT_LINKED, user.getClass().getName())))
        );
    }

    /**
     * The outcome of linking a login to a user.
     */
    enum Outcome {

        /** The login is linked to the user by this call. */
        LINKED,

        /** The login was linked to the user already. */
        ALREADY_LINKED,

        /** The login is linked to another user. */
        LINKED_TO_OTHER

    }

    /**
     * Links the login with the given subject by the given provider to the given user, unless it is linked already.
     *
     * @param user The user.
     * @param provider The name of the provider.
     * @param subject What identifies the user at the provider.
     * @return The outcome.
     */
    Outcome link(SecurityUser user, String provider, String subject) {
        var linked = find(provider, subject);

        if (linked.isEmpty()) {
            try {
                get().linkExternalLogin(user, provider, subject);
                return Outcome.LINKED;
            }
            catch (Exception e) { // An interceptor of the application may rethrow a checked exception without declaring it.
                linked = find(provider, subject);

                if (linked.isEmpty()) {
                    throw e;
                }
            }
        }

        return linked.get().getCallerUniqueId().equals(user.getCallerUniqueId()) ? Outcome.ALREADY_LINKED : Outcome.LINKED_TO_OTHER;
    }

    /**
     * Returns the user to whom the login with the given subject by the given provider is linked, if any.
     */
    Optional<SecurityUser> find(String provider, String subject) {
        return get().findByExternalLogin(provider, subject);
    }

    /**
     * Returns the names of the providers whose logins are linked to the given user.
     *
     * @param user The user.
     * @return The names of the providers.
     * @throws IllegalStateException When the application has no {@link SecurityExternalLoginStore}.
     */
    public List<String> findProviders(SecurityUser user) {
        return List.copyOf(get().findProviders(user));
    }

    /**
     * Checks that a provider with the given name is configured.
     *
     * @param provider The name of the provider.
     * @throws IllegalArgumentException When no such provider is configured.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public void requireProvider(String provider) {
        SecuritySettings.of(CurrentExchange.request().getServletContext()).requireProvider(provider);
    }

    /**
     * Unlinks all logins by the given provider from the given user, who is logged in by the current request, and forgets every login with remember me of the
     * user, except the one of that request: a remember me does not tell by which login it came. A linked provider does not need to be configured anymore.
     *
     * @param user The user.
     * @param provider The name of the provider.
     * @param onStored What to run once a linked one is unlinked, also when a later step throws.
     * @throws IllegalArgumentException When no such provider is configured, nor linked to the user.
     * @throws IllegalStateException When the application has no {@link SecurityExternalLoginStore}.
     */
    public void unlink(SecurityUser user, String provider, Runnable onStored) {
        var linked = provider != null && findProviders(user).contains(provider);

        if (!linked) {
            requireProvider(provider);
        }

        get().unlinkExternalLogin(user, provider);

        if (linked) {
            onStored.run();
        }

        tokenStores.find().ifPresent(tokenStore -> rememberMeStore.forgetOthers(tokenStore, user));
    }

    /**
     * Unlinks all logins by a provider from the given user, when the application has a {@link SecurityExternalLoginStore}.
     */
    void unlinkAll(SecurityUser user) {
        store.get().ifPresent(found -> found.findProviders(user).forEach(provider -> found.unlinkExternalLogin(user, provider)));
    }

}
