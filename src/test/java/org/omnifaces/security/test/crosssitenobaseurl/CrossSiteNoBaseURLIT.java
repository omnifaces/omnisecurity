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
package org.omnifaces.security.test.crosssitenobaseurl;

import org.jboss.arquillian.container.test.api.Deployer;
import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.arquillian.junit5.ArquillianExtension;
import org.jboss.arquillian.test.api.ArquillianResource;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.crosssitenobaseurl.config.WithBaseURL;
import org.omnifaces.security.test.crosssitenobaseurl.config.WithoutBaseURL;
import org.omnifaces.security.test.notokenstore.control.StubTokenStore;

/**
 * {@code refuseCrossSiteRequests} without a {@code baseURL} fails the deployment.
 */
@ExtendWith(ArquillianExtension.class)
public class CrossSiteNoBaseURLIT {

    private static final String DEPLOYMENT = "cross-site-no-base-url";
    private static final String CONTROL = "cross-site-base-url";

    @ArquillianResource
    private Deployer deployer;

    @Deployment(name = DEPLOYMENT, managed = false, testable = false)
    public static WebArchive createDeployment() {
        return createDeployment(DEPLOYMENT, WithoutBaseURL.class);
    }

    @Deployment(name = CONTROL, managed = false, testable = false)
    public static WebArchive createControlDeployment() {
        return createDeployment(CONTROL, WithBaseURL.class);
    }

    private static WebArchive createDeployment(String name, Class<?> config) {
        return OmniSecurityIT.createWebArchive(CrossSiteNoBaseURLIT.class, name).addClasses(config, StubTokenStore.class);
    }

    @Test
    void missingBaseURLFailsDeployment() {
        OmniSecurityIT.assertDeploymentFails(deployer, DEPLOYMENT, CONTROL);
    }

}
