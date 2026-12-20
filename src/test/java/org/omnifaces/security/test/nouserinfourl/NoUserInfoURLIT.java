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
package org.omnifaces.security.test.nouserinfourl;

import org.jboss.arquillian.container.test.api.Deployer;
import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.arquillian.junit5.ArquillianExtension;
import org.jboss.arquillian.test.api.ArquillianResource;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.noexternalloginstore.control.StubExternalLoginStore;
import org.omnifaces.security.test.nouserinfourl.control.StubUserFinder;

/**
 * A custom provider without user info URL and without a {@code SecurityOAuthUserFinder} fails the deployment, not the first login.
 */
@ExtendWith(ArquillianExtension.class)
public class NoUserInfoURLIT {

    private static final String DEPLOYMENT = "no-finder";
    private static final String CONTROL = "finder";

    @ArquillianResource
    private Deployer deployer;

    @Deployment(name = DEPLOYMENT, managed = false, testable = false)
    public static WebArchive createDeployment() {
        return OmniSecurityIT.createWebArchive(NoUserInfoURLIT.class).addClass(StubExternalLoginStore.class);
    }

    @Deployment(name = CONTROL, managed = false, testable = false)
    public static WebArchive createControlDeployment() {
        return OmniSecurityIT.createWebArchive(NoUserInfoURLIT.class, CONTROL).addClass(StubExternalLoginStore.class).addClass(StubUserFinder.class);
    }

    @Test
    void providerWithoutUserInfoURLFailsDeployment() {
        OmniSecurityIT.assertDeploymentFails(deployer, DEPLOYMENT, CONTROL);
    }

}
