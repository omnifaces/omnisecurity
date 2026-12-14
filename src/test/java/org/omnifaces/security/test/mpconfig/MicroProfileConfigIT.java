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
package org.omnifaces.security.test.mpconfig;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.config.PageServlet;

/**
 * A {@code ${config:...}} expression in {@code @SecurityConfig} resolves by MicroProfile Config, here from {@code META-INF/microprofile-config.properties} of
 * the application.
 */
@EnabledIfSystemProperty(named = "it.server", matches = "wildfly|glassfish|payara")
public class MicroProfileConfigIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchive(MicroProfileConfigIT.class).addClass(PageServlet.class);
    }

    @Test
    void loginPageResolvesByMicroProfileConfig() {
        assertEquals(TestConfig.LOGIN_PAGE, redirectPath(get("user/page")));
    }

}
