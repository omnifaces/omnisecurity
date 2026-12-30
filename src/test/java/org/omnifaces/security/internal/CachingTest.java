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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * A response with a secret gets {@code no-store}, unless it has it already. When it is too late for that, it fails during development, else it warns.
 */
class CachingTest {

    private static final String PATH = "/user/mfa.xhtml";
    private static final Logger LOGGER = Logger.getLogger(Caching.class.getName());

    private String projectStage;
    private SecuritySettings settings;
    private final List<String> cacheControl = new ArrayList<>();
    private final List<String> logged = new ArrayList<>();
    private final Handler handler = new Handler() {

        @Override
        public void publish(LogRecord logRecord) {
            logged.add(logRecord.getMessage());
        }

        @Override
        public void flush() {
            // Nothing to flush.
        }

        @Override
        public void close() {
            // Nothing to close.
        }

    };

    @BeforeEach
    void captureLog() {
        LOGGER.addHandler(handler);
        LOGGER.setUseParentHandlers(false);
    }

    @AfterEach
    void releaseLog() {
        LOGGER.removeHandler(handler);
        LOGGER.setUseParentHandlers(true);
    }

    @Test
    void setsHeader() {
        cacheControl.add("private");
        forbid(false);
        assertEquals(List.of("no-store"), cacheControl);
        assertTrue(logged.isEmpty(), logged::toString);
    }

    @Test
    void keepsHeaderWhichForbidsAlready() {
        cacheControl.add("no-cache,no-store,must-revalidate");
        forbid(false);
        forbid(true);
        assertEquals(List.of("no-cache,no-store,must-revalidate"), cacheControl);
        assertTrue(logged.isEmpty(), logged::toString);
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = { "Production", "SystemTest", "UnitTest" })
    void warnsWhenTooLate(String stage) {
        projectStage = stage;
        forbid(true);
        assertTrue(cacheControl.isEmpty(), cacheControl::toString);
        assertEquals(1, logged.size());
        assertTrue(logged.get(0).contains(PATH) && logged.get(0).contains("CacheControlFilter"), logged::toString);
    }

    @Test
    void failsWhenTooLateInDevelopment() {
        projectStage = "Development";
        var exception = assertThrows(IllegalStateException.class, () -> forbid(true));
        assertTrue(exception.getMessage().contains(PATH) && exception.getMessage().contains("CacheControlFilter"), exception.getMessage());
        assertTrue(logged.isEmpty(), logged::toString);
    }

    private void forbid(boolean committed) {
        var context = Stubs.stub(ServletContext.class, (method, args) -> switch (method) {
            case "getInitParameter" -> "jakarta.faces.PROJECT_STAGE".equals(args[0]) ? projectStage : null;
            case "getAttribute" -> settings;
            case "setAttribute" -> null;
            default -> throw new UnsupportedOperationException(method);
        });
        settings = SecuritySettings.register(context, null);
        settings.unregister();
        var request = Stubs.stub(HttpServletRequest.class, (method, args) -> "getServletPath".equals(method) ? PATH : context);
        Caching.forbid(request, Stubs.stub(HttpServletResponse.class, (method, args) -> switch (method) {
            case "isCommitted" -> committed;
            case "getHeaders" -> List.copyOf(cacheControl);
            case "setHeader" -> {
                cacheControl.clear();
                cacheControl.add((String) args[1]);
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        }));
    }

}
