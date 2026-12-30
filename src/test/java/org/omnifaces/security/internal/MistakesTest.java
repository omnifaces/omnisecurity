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

import java.util.List;
import java.util.logging.Logger;

import jakarta.servlet.ServletContext;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.omnifaces.security.SecurityConfig;

/**
 * A mistake of the application fails during development, else it logs a warning. The project stage tells which it is, and without one a base URL on the machine
 * of the developer does.
 */
class MistakesTest {

    private static final String MESSAGE = "Mistake.";

    private String projectStage;
    private SecuritySettings settings;

    @SecurityConfig(baseURL = "http://localhost:8080/app")
    private static class OnLocalhost {
    }

    @SecurityConfig(baseURL = "https://127.0.0.1:8443")
    private static class OnLoopbackAddress {
    }

    @SecurityConfig(baseURL = "https://example.com")
    private static class OnPublicHost {
    }

    @SecurityConfig(baseURL = "https://app.local")
    private static class OnLocalNetwork {
    }

    @SecurityConfig(baseURL = "http://#{request.serverName}:8080")
    private static class OnHostOfRequest {
    }

    @SecurityConfig
    private static class WithoutBaseURL {
    }

    @ParameterizedTest
    @ValueSource(classes = { OnLocalhost.class, OnLoopbackAddress.class })
    void failsWithBaseURLOnMachineOfDeveloper(Class<?> config) {
        assertFails(config);
    }

    @ParameterizedTest
    @ValueSource(classes = { OnPublicHost.class, OnLocalNetwork.class, OnHostOfRequest.class, WithoutBaseURL.class })
    void warnsWithAnyOtherBaseURL(Class<?> config) {
        assertWarns(config);
    }

    @ParameterizedTest
    @ValueSource(strings = { "Production", "SystemTest", "UnitTest" })
    void otherProjectStageGoesBeforeBaseURL(String stage) {
        projectStage = stage;
        assertWarns(OnLocalhost.class);
    }

    @Test
    void failsInDevelopmentWithAnyBaseURL() {
        projectStage = "Development";
        assertFails(OnPublicHost.class);
        assertFails(WithoutBaseURL.class);
    }

    private void assertFails(Class<?> config) {
        assertEquals(MESSAGE, assertThrows(IllegalStateException.class, () -> report(config)).getMessage());
    }

    private void assertWarns(Class<?> config) {
        assertEquals(List.of(MESSAGE), RecordedLog.of(Mistakes.class, () -> report(config)));
    }

    private void report(Class<?> config) {
        var context = Stubs.stub(ServletContext.class, (method, args) -> switch (method) {
            case "getInitParameter" -> "jakarta.faces.PROJECT_STAGE".equals(args[0]) ? projectStage : null;
            case "getAttribute" -> settings;
            case "setAttribute" -> null;
            default -> throw new UnsupportedOperationException(method);
        });
        settings = SecuritySettings.register(context, config.getAnnotation(SecurityConfig.class));
        settings.unregister();
        Mistakes.report(context, Logger.getLogger(Mistakes.class.getName()), MESSAGE);
    }

}
