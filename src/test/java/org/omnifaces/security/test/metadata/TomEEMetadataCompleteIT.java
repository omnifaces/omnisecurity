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
package org.omnifaces.security.test.metadata;

import org.jboss.arquillian.container.test.api.Deployer;
import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.arquillian.junit5.ArquillianExtension;
import org.jboss.arquillian.test.api.ArquillianResource;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.junit.jupiter.api.extension.ExtendWith;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * TomEE switches off CDI for a {@code metadata-complete} {@code web.xml}, and with it Jakarta Security: OmniSecurity then fails the deployment.
 */
@ExtendWith(ArquillianExtension.class)
@EnabledIfSystemProperty(named = "it.server", matches = "tomee")
public class TomEEMetadataCompleteIT {

    private static final String DEPLOYMENT = "metadata-complete";
    private static final String CONTROL = "metadata-incomplete";

    @ArquillianResource
    private Deployer deployer;

    @Deployment(name = DEPLOYMENT, managed = false, testable = false)
    public static WebArchive createDeployment() {
        return OmniSecurityIT.createWebArchive(TomEEMetadataCompleteIT.class);
    }

    @Deployment(name = CONTROL, managed = false, testable = false)
    public static WebArchive createControlDeployment() {
        var archive = OmniSecurityIT.createWebArchive(TomEEMetadataCompleteIT.class, CONTROL);
        return OmniSecurityIT.replaceInWebXml(archive, "metadata-complete=\"true\"", "metadata-complete=\"false\"");
    }

    @Test
    void deploymentFails() {
        OmniSecurityIT.assertDeploymentFails(deployer, DEPLOYMENT, CONTROL);
    }

}
