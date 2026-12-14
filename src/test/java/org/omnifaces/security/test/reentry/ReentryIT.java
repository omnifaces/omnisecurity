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
package org.omnifaces.security.test.reentry;

import org.jboss.arquillian.container.test.api.Deployer;
import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.arquillian.junit5.ArquillianExtension;
import org.jboss.arquillian.test.api.ArquillianResource;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.reentry.control.PlainConfig;

/**
 * A bean of a {@code ${...}} expression in {@code @SecurityConfig} which reads the settings while it is created fails the deployment.
 */
@ExtendWith(ArquillianExtension.class)
public class ReentryIT {

    private static final String DEPLOYMENT = "reentrant-bean";
    private static final String CONTROL = "plain-bean";

    @ArquillianResource
    private Deployer deployer;

    @Deployment(name = DEPLOYMENT, managed = false, testable = false)
    public static WebArchive createDeployment() {
        return OmniSecurityIT.createWebArchive(ReentryIT.class);
    }

    @Deployment(name = CONTROL, managed = false, testable = false)
    public static WebArchive createControlDeployment() {
        return OmniSecurityIT.createWebArchive(ReentryIT.class, CONTROL)
            .deleteClass(TestConfig.class).deleteClass(ReentrantPages.class).addPackage(PlainConfig.class.getPackage());
    }

    @Test
    void beanWhichReadsSettingsWhileResolvedFailsDeployment() {
        OmniSecurityIT.assertDeploymentFails(deployer, DEPLOYMENT, CONTROL);
    }

}
