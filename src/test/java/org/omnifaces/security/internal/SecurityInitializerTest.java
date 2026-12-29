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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.Set;

import jakarta.servlet.FilterRegistration;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletContextEvent;
import jakarta.servlet.ServletContextListener;
import jakarta.servlet.SessionCookieConfig;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;

class SecurityInitializerTest {

    @SecurityConfig(loginPage = "/first.xhtml")
    private static final class FirstConfig {
    }

    @SecurityConfig(loginPage = "/second.xhtml")
    private static final class SecondConfig {
    }

    @Test
    void oneConfigIsFound() {
        assertEquals("/first.xhtml", SecurityInitializer.findConfig(Set.of(FirstConfig.class, String.class)).loginPage());
    }

    @Test
    void applicationWithoutCDIFailsToStart() {
        var listeners = new ArrayList<ServletContextListener>();
        var attributes = new HashMap<String, Object>();
        var context = Stubs.stub(ServletContext.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            case "addListener" -> {
                listeners.add((ServletContextListener) args[0]);
                yield null;
            }
            case "getSessionCookieConfig" -> Stubs.stub(SessionCookieConfig.class, (setter, values) -> null);
            case "addFilter" -> Stubs.stub(FilterRegistration.Dynamic.class, (setter, values) -> null);
            default -> null;
        });
        new SecurityInitializer().onStartup(Set.of(), context);
        var event = new ServletContextEvent(context);

        try {
            var exception = assertThrows(IllegalStateException.class, () -> listeners.get(0).contextInitialized(event));
            assertTrue(exception.getMessage().startsWith("OmniSecurity needs CDI"), exception.getMessage());
        }
        finally {
            listeners.get(0).contextDestroyed(event);
        }
    }

    @Test
    void noConfigGivesNull() {
        assertNull(SecurityInitializer.findConfig(null));
        assertNull(SecurityInitializer.findConfig(Set.of(String.class, SecuritySettings.Defaults.class)));
    }

    @Test
    void twoConfigsFailNamingBoth() {
        var exception = assertThrows(IllegalStateException.class, () -> SecurityInitializer.findConfig(Set.of(SecondConfig.class, FirstConfig.class)));
        assertEquals(
            "There must be at most one class annotated with @SecurityConfig, found: " + FirstConfig.class.getName() + ", " + SecondConfig.class.getName(),
            exception.getMessage()
        );
    }

}
