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
package org.omnifaces.security.test.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * The expressions in {@code @SecurityConfig} resolve against the CDI beans of the application: {@code ${...}} once, at the latest when the application starts,
 * and {@code #{...}} on every request, after which a {@code @Dependent} bean is destroyed, and a bean of another scope is not. The {@code beanName} renames the
 * {@code security} bean. A bean which first needs the settings during a request finds them.
 */
public class ConfigIT extends OmniSecurityIT {

    private static final int FIRST_ERROR_STATUS = 400;

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchive(ConfigIT.class);
    }

    @Test
    void loginPageFromELExpression() {
        var response = get("user/page");
        assertEquals(302, response.statusCode());
        assertEquals(TestPages.LOGIN_PAGE, redirectPath(response));
    }

    @Test
    void loginPageELIsEvaluatedOnEveryRequest() {
        assertEquals(TestPages.LOGIN_PAGE, redirectPath(get("user/page")));
        assertEquals("/a" + TestPages.LOGIN_PAGE, redirectPath(get("user/page?" + TestPages.TENANT + "=a")));
        assertEquals("/b" + TestPages.LOGIN_PAGE, redirectPath(get("user/page?" + TestPages.TENANT + "=b")));
    }

    @Test
    void loginPageELWhichGivesTwoSlashesFailsWithoutRedirect() {
        var response = get("user/page?" + TestPages.TENANT + "=");
        assertTrue(response.statusCode() >= FIRST_ERROR_STATUS, () -> "Status " + response.statusCode());
        assertEquals(Optional.empty(), response.headers().firstValue("Location"));
    }

    @Test
    void dependentBeanIsDestroyedAfterEvaluation() {
        var destroyed = Integer.parseInt(get("destroyed").body());
        get("user/page");
        assertEquals(destroyed + 1, Integer.parseInt(get("destroyed").body()));
        get("user/page");
        assertEquals(destroyed + 2, Integer.parseInt(get("destroyed").body()));
    }

    @Test
    void applicationScopedBeanIsNotDestroyedAfterEvaluation() {
        get("user/page");
        get("user/page");
        assertEquals("0", get("destroyed?application").body());
    }

    @Test
    void landingPageELIsEvaluatedOnceAtStartup() {
        assertEquals(TestLanding.PAGE + 1, get("landing").body());
        assertEquals(TestLanding.PAGE + 1, get("landing").body());
    }

    @Test
    void settingsReachHasherCreatedDuringRequest() {
        assertEquals(String.valueOf(TestConfig.ITERATIONS), get("hash?password=secret").body().split(":")[1]);
    }

    @Test
    void securityBeanHasConfiguredName() {
        assertEquals("1", get("beanname?name=" + TestConfig.BEAN_NAME).body());
        assertEquals("0", get("beanname?name=security").body());
    }

}
