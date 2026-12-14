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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import jakarta.servlet.ServletContext;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;

class SecuritySettingsTest {

    private static final String LOGIN_PAGE = "omnisecurity.test.login";
    private static final String JAVA_VERSION = "java.specification.version";

    @SecurityConfig(landingPage = "${sys:omnisecurity.test.missing}")
    private static final class MissingValue {
    }

    @SecurityConfig(loginPage = "${sys:" + LOGIN_PAGE + "}")
    private static final class PropertyValue {
    }

    @SecurityConfig(landingPage = "${pages.landing}")
    private static final class BeanValue {
    }

    @SecurityConfig(landingPage = "#{undefined.bean}", loginFailedMessage = "#{i18n.loginFailed} (${sys:" + JAVA_VERSION + "})")
    private static final class ELValue {
    }

    @SecurityConfig(rememberMeMaxAge = "30D")
    private static final class UnparseableMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "-P1D")
    private static final class NegativeMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "P0D")
    private static final class ZeroMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "PT0.5S")
    private static final class SubSecondMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "PT2147483648S")
    private static final class TooLargeMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "PT2147483647S")
    private static final class LargestMaxAge {
    }

    @SecurityConfig(rememberMeMaxAge = "#{config.rememberMeMaxAge}")
    private static final class ELMaxAge {
    }

    private final List<SecuritySettings> registered = new ArrayList<>();

    private SecuritySettings register(ServletContext servletContext, SecurityConfig config) {
        var settings = SecuritySettings.register(servletContext, config);
        registered.add(settings);
        return settings;
    }

    @AfterEach
    void unregister() {
        registered.forEach(SecuritySettings::unregister);
    }

    @Test
    void currentReturnsRegisteredSettings() {
        var settings = register(servletContext(), null);
        assertSame(settings, SecuritySettings.current());
    }

    @Test
    void currentFailsAfterUnregister() {
        register(servletContext(), null).unregister();
        assertThrows(IllegalStateException.class, SecuritySettings::current);
    }

    @Test
    void secondRegistrationWithSameClassLoaderFails() {
        register(servletContext(), null);
        assertThrows(IllegalStateException.class, () -> SecuritySettings.register(servletContext(), null));
    }

    @Test
    void uninitializedApplicationFails() {
        var servletContext = servletContext();
        assertThrows(IllegalStateException.class, () -> SecuritySettings.of(servletContext));
    }

    @Test
    void missingValueFailsAtStartup() {
        var settings = register(servletContext(), MissingValue.class.getAnnotation(SecurityConfig.class));
        assertThrows(IllegalStateException.class, () -> settings.resolve());
    }

    @Test
    void firstUseBeforeStartupResolvesOnce() {
        var settings = register(servletContext(), PropertyValue.class.getAnnotation(SecurityConfig.class));
        System.setProperty(LOGIN_PAGE, "/first");

        try {
            assertEquals("/first", settings.getLoginPage());
            System.setProperty(LOGIN_PAGE, "/second");
            settings.resolve();
            assertEquals("/first", settings.getLoginPage());
        }
        finally {
            System.clearProperty(LOGIN_PAGE);
        }
    }

    @Test
    void beanWhichReadsSettingsWhileResolvedFails() {
        var settings = register(servletContext(), BeanValue.class.getAnnotation(SecurityConfig.class));
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(expression -> settings.getLogoutPage()));
        assertTrue(exception.getMessage().contains("may not use them while it is created or while its property is read"), exception.getMessage());
    }

    @Test
    void resolveAfterFailedResolveTriesAgain() {
        var settings = register(servletContext(), BeanValue.class.getAnnotation(SecurityConfig.class));
        assertThrows(IllegalStateException.class, () -> settings.resolve(expression -> settings.getLogoutPage()));
        settings.resolve(expression -> "/home");
        assertEquals("/home", settings.getLandingPage());
    }

    @Test
    void elIsNotEvaluatedAtStartup() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    @Test
    void loginFailedMessageUsesGivenEvaluator() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        var expected = "Wrong #{i18n.loginFailed} (" + System.getProperty(JAVA_VERSION) + ")";
        assertEquals(expected, settings.getLoginFailedMessage(expression -> "Wrong " + expression));
    }

    @Test
    void loginFailedMessageFallsBackToDefault() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals("Login failed.", settings.getLoginFailedMessage(expression -> {
            throw new IllegalArgumentException(expression);
        }));
    }

    @Test
    void loginFailedMessageLogsWarningOnlyOnFirstFailure() {
        var settings = register(servletContext(), ELValue.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        var records = new ArrayList<LogRecord>();
        var handler = new Handler() {

            @Override
            public void publish(LogRecord record) {
                records.add(record);
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }

        };
        var logger = Logger.getLogger(SecuritySettings.class.getName());
        var level = logger.getLevel();
        logger.setLevel(Level.FINE);
        logger.addHandler(handler);

        try {
            for (int i = 0; i < 2; i++) {
                settings.getLoginFailedMessage(expression -> {
                    throw new IllegalArgumentException(expression);
                });
            }
        }
        finally {
            logger.removeHandler(handler);
            logger.setLevel(level);
        }

        assertEquals(2, records.size());
        assertEquals(Level.WARNING, records.get(0).getLevel());
        assertNotNull(records.get(0).getThrown());
        assertEquals(Level.FINE, records.get(1).getLevel());
        assertNull(records.get(1).getThrown());
    }

    @Test
    void rememberMeMaxAgeDefaultsToThirtyDays() {
        var settings = register(servletContext(), null);
        assertEquals(Duration.ofDays(30), settings.getRememberMeMaxAge());
    }

    @Test
    void rememberMeMaxAgeOfIntegerMaxValueSecondsIsAccepted() {
        var settings = register(servletContext(), LargestMaxAge.class.getAnnotation(SecurityConfig.class));
        settings.resolve();
        assertEquals(Integer.MAX_VALUE, settings.getRememberMeMaxAge().toSeconds());
    }

    @Test
    void invalidRememberMeMaxAgeFailsAtStartup() {
        for (var type : List.of(UnparseableMaxAge.class, NegativeMaxAge.class, ZeroMaxAge.class, SubSecondMaxAge.class, TooLargeMaxAge.class)) {
            var settings = register(servletContext(), type.getAnnotation(SecurityConfig.class));
            var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
            assertTrue(exception.getMessage().contains("rememberMeMaxAge"), exception.getMessage());
            settings.unregister();
        }
    }

    @Test
    void rememberMeMaxAgeWithELIsNotCheckedAtStartup() {
        var settings = register(servletContext(), ELMaxAge.class.getAnnotation(SecurityConfig.class));
        assertDoesNotThrow(() -> settings.resolve());
    }

    private static ServletContext servletContext() {
        var attributes = new HashMap<String, Object>();
        return proxy(ServletContext.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
    }

    private interface MethodHandler {

        Object handle(String method, Object[] args);

    }

    private static <T> T proxy(Class<T> type, MethodHandler handler) {
        return type
            .cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, (proxy, method, args) -> handler.handle(method.getName(), args)));
    }

}
