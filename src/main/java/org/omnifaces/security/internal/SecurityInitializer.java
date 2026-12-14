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

import java.util.Set;

import jakarta.enterprise.inject.spi.CDI;
import jakarta.servlet.ServletContainerInitializer;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.annotation.HandlesTypes;

import org.omnifaces.security.SecurityConfig;

/**
 * Finds the {@link SecurityConfig} when the web application starts, and keeps it as {@link SecuritySettings}.
 */
@HandlesTypes(SecurityConfig.class)
public class SecurityInitializer implements ServletContainerInitializer {

    private static final String CDI_NOT_ACTIVE = "OmniSecurity needs CDI, which is not active for this web application."
        + " On TomEE, leave metadata-complete out of web.xml.";

    /**
     * Fails the start of the application when CDI is not active for it, e.g. on TomEE with a {@code metadata-complete} {@code web.xml}, or when a
     * {@code ${...}} expression of the settings has no value; and forgets the settings when it stops.
     */
    private static final class Lifecycle implements ServletContextListener {

        private final SecuritySettings settings;

        Lifecycle(SecuritySettings settings) {
            this.settings = settings;
        }

        @Override
        public void contextInitialized(ServletContextEvent event) {
            try {
                CDI.current().getBeanManager();
            }
            catch (IllegalStateException e) {
                throw new IllegalStateException(CDI_NOT_ACTIVE, e);
            }

            settings.resolve();
        }

        @Override
        public void contextDestroyed(ServletContextEvent event) {
            settings.unregister();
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
    }

}
