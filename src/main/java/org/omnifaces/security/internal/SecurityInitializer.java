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

import java.util.EnumSet;
import java.util.Set;

import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.enterprise.inject.spi.CDI;
import jakarta.security.enterprise.identitystore.RememberMeIdentityStore;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContainerInitializer;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.annotation.HandlesTypes;

import org.omnifaces.security.SecurityConfig;

/**
 * Finds the {@link SecurityConfig} when the web application starts, and keeps it as {@link SecuritySettings}. Maps {@link CurrentExchange} on all dispatches,
 * before and after the declared filters.
 */
@HandlesTypes(SecurityConfig.class)
public class SecurityInitializer implements ServletContainerInitializer {

    private static final String CDI_NOT_ACTIVE = "OmniSecurity needs CDI, which is not active for this web application."
        + " On TomEE, leave metadata-complete out of web.xml.";
    private static final String OWN_REMEMBER_ME_STORE = "OmniSecurity provides the RememberMeIdentityStore for remember me."
        + " Remove the one of the application: %s";
    private static final String ALL_URLS = "/*";
    private static final boolean BEFORE_DECLARED_FILTERS = false;
    private static final boolean AFTER_DECLARED_FILTERS = true;

    /**
     * Fails the start of the application when CDI is not active for it, e.g. on TomEE with a {@code metadata-complete} {@code web.xml}, when a {@code ${...}}
     * expression of the settings has no value, when a setting without {@code #{...}} is invalid, see {@link SecuritySettings#resolve()}, or when the
     * application has its own {@link RememberMeIdentityStore}, which makes the one of OmniSecurity ambiguous; and forgets the settings when it stops.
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

            if (settings.hasMagicLinks()) {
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
        SecurityConfig config = null;

        for (var type : classes == null ? Set.<Class<?>>of() : classes) {
            var annotation = type.getAnnotation(SecurityConfig.class);

            if (annotation != null && type != SecuritySettings.Defaults.class) {
                if (config != null) {
                    throw new IllegalStateException("There must be at most one class annotated with @SecurityConfig, found another one on " + type.getName());
                }

                config = annotation;
            }
        }

        servletContext.addListener(new Lifecycle(SecuritySettings.register(servletContext, config)));
        addCurrentExchange(servletContext, BEFORE_DECLARED_FILTERS);
        addCurrentExchange(servletContext, AFTER_DECLARED_FILTERS);
    }

    // Helpers -----------------------------------------------------------------------------------------------------------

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
