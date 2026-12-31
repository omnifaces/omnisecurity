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

import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.enterprise.inject.spi.CDI;
import jakarta.security.enterprise.identitystore.RememberMeIdentityStore;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContainerInitializer;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.SessionTrackingMode;
import jakarta.servlet.annotation.HandlesTypes;

import org.omnifaces.security.SecurityConfig;

/**
 * Finds the {@link SecurityConfig} when the web application starts, and keeps it as {@link SecuritySettings}. Maps {@link CurrentExchange} on all dispatches,
 * before and after the declared filters. Lets the session ID come by cookie only: for a request with an ID in its URL, a server writes the current ID into the
 * URLs of the response, so whoever held back such a request during the login of another person would read the new ID. Hides the session cookie from scripts,
 * because not every server does so by itself.
 */
@HandlesTypes(SecurityConfig.class)
public class SecurityInitializer implements ServletContainerInitializer {

    private static final String CDI_NOT_ACTIVE = "OmniSecurity needs CDI, which is not active for this web application."
        + " On TomEE, leave metadata-complete out of web.xml.";
    private static final String OWN_REMEMBER_ME_STORE = "OmniSecurity provides the RememberMeIdentityStore for remember me."
        + " Remove the one of the application: %s";
    private static final String MULTIPLE_CONFIGS = "There must be at most one class annotated with @SecurityConfig, found: ";
    private static final String ALL_URLS = "/*";
    private static final boolean BEFORE_DECLARED_FILTERS = false;
    private static final boolean AFTER_DECLARED_FILTERS = true;

    /**
     * Fails the start of the application when CDI is not active for it, e.g. on TomEE with a {@code metadata-complete} {@code web.xml}, when a {@code ${...}}
     * expression of the settings has no value, when a setting without {@code #{...}} is invalid, see {@link SecuritySettings#resolve()}, or when the
     * application has its own {@link RememberMeIdentityStore}, which makes the one of OmniSecurity ambiguous, or when it lacks a store, or a method of a store
     * or mailer, which the settings need; and forgets the settings when it stops.
     */
    private static final class Lifecycle implements ServletContextListener {

        private final SecuritySettings settings;

        Lifecycle(SecuritySettings settings) {
            this.settings = settings;
        }

        @Override
        public void contextInitialized(ServletContextEvent event) {
            BeanManager beanManager;

            try {
                beanManager = CDI.current().getBeanManager();
            }
            catch (IllegalStateException e) {
                throw new IllegalStateException(CDI_NOT_ACTIVE, e);
            }

            settings.resolve();
            requireNoOwnRememberMeIdentityStore(beanManager);

            if (settings.getMaxLoginFailures() > 0) {
                LoginFailures.require(beanManager);
            }

            if (settings.hasFixedLinkPage(LinkKind.EMAIL_CHANGE)) {
                EmailChanges.require(beanManager, settings.hasFixedLinkPage(LinkKind.EMAIL_CHANGE_UNDO));
            }

            if (settings.hasFixedLinkPage(LinkKind.ACCOUNT_DELETION)) {
                AccountDeletion.require(beanManager);
            }

            if (settings.hasProviders()) {
                CDI.current().select(ProviderClient.class).get().require(settings.getProviders());
                CDI.current().select(ExternalLogins.class).get().require();
            }

            if (settings.hasLinks() && (!settings.hasProviders() || CDI.current().select(TokenLinks.class).get().canSend())) {
                CDI.current().select(TokenStores.class).get().require();
            }
        }

        @Override
        public void contextDestroyed(ServletContextEvent event) {
            settings.unregister();
        }

        // Helpers -------------------------------------------------------------------------------------------------------

        private static void requireNoOwnRememberMeIdentityStore(BeanManager beanManager) {
            var own = beanManager.getBeans(RememberMeIdentityStore.class).stream().map(Bean::getBeanClass).filter(type -> type != RememberMeStore.class)
                .map(Class::getName).toList();

            if (!own.isEmpty()) {
                throw new IllegalStateException(String.format(OWN_REMEMBER_ME_STORE, own));
            }
        }

    }

    @Override
    public void onStartup(Set<Class<?>> classes, ServletContext servletContext) {
        servletContext.setSessionTrackingModes(EnumSet.of(SessionTrackingMode.COOKIE));
        servletContext.getSessionCookieConfig().setHttpOnly(true);
        servletContext.addListener(new Lifecycle(SecuritySettings.register(servletContext, findConfig(classes))));
        addCurrentExchange(servletContext, BEFORE_DECLARED_FILTERS);
        addCurrentExchange(servletContext, AFTER_DECLARED_FILTERS);
    }

    // Helpers -----------------------------------------------------------------------------------------------------------

    /**
     * Returns the {@link SecurityConfig} of the given classes, or {@code null} when none has it.
     *
     * @throws IllegalStateException When more than one class has it; the message names them all.
     */
    static SecurityConfig findConfig(Set<Class<?>> classes) {
        var configured = classes == null
            ? List.<Class<?>>of()
            : classes.stream()
                .filter(type -> type.isAnnotationPresent(SecurityConfig.class) && type != SecuritySettings.Defaults.class)
                .sorted(Comparator.comparing(Class::getName))
                .toList();

        if (configured.size() > 1) {
            throw new IllegalStateException(MULTIPLE_CONFIGS + configured.stream().map(Class::getName).collect(Collectors.joining(", ")));
        }

        return configured.isEmpty() ? null : configured.get(0).getAnnotation(SecurityConfig.class);
    }

    /**
     * Maps {@link CurrentExchange} on all dispatches, before or after the declared filters.
     */
    private static void addCurrentExchange(ServletContext servletContext, boolean afterDeclaredFilters) {
        var name = CurrentExchange.class.getName() + (afterDeclaredFilters ? ".after" : ".before");
        var filter = servletContext.addFilter(name, new CurrentExchange(afterDeclaredFilters));
        filter.setAsyncSupported(true);
        filter.addMappingForUrlPatterns(EnumSet.allOf(DispatcherType.class), afterDeclaredFilters, ALL_URLS);
    }

}
