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
package org.omnifaces.security.test.nologinfailures;

import org.jboss.arquillian.container.test.api.Deployer;
import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.arquillian.junit5.ArquillianExtension;
import org.jboss.arquillian.test.api.ArquillianResource;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.nologinfailures.stores.CountingUser;
import org.omnifaces.security.test.nologinfailures.stores.CountingUserStore;
import org.omnifaces.security.test.nologinfailures.stores.StoreOfUserWithoutCount;
import org.omnifaces.security.test.nologinfailures.stores.StubUser;
import org.omnifaces.security.test.nologinfailures.stores.UserStoreWithoutCount;

/**
 * {@code maxLoginFailures} without the methods which count login failures fails the deployment, not the first login.
 */
@ExtendWith(ArquillianExtension.class)
public class NoLoginFailuresIT {

    private static final String STORE_WITHOUT_COUNT = "store-without-count";
    private static final String USER_WITHOUT_COUNT = "user-without-count";
    private static final String CONTROL = "with-count";

    @ArquillianResource
    private Deployer deployer;

    @Deployment(name = STORE_WITHOUT_COUNT, managed = false, testable = false)
    public static WebArchive createDeploymentOfStoreWithoutCount() {
        return createDeployment(STORE_WITHOUT_COUNT, UserStoreWithoutCount.class);
    }

    @Deployment(name = USER_WITHOUT_COUNT, managed = false, testable = false)
    public static WebArchive createDeploymentOfUserWithoutCount() {
        return createDeployment(USER_WITHOUT_COUNT, StoreOfUserWithoutCount.class);
    }

    @Deployment(name = CONTROL, managed = false, testable = false)
    public static WebArchive createControlDeployment() {
        return createDeployment(CONTROL, CountingUserStore.class);
    }

    private static WebArchive createDeployment(String name, Class<?> userStore) {
        return OmniSecurityIT.createWebArchive(NoLoginFailuresIT.class, name).addClasses(StubUser.class, CountingUser.class, userStore);
    }

    @Test
    void storeWithoutCountFailsDeployment() {
        OmniSecurityIT.assertDeploymentFails(deployer, STORE_WITHOUT_COUNT, CONTROL);
    }

    @Test
    void userWithoutCountFailsDeployment() {
        OmniSecurityIT.assertDeploymentFails(deployer, USER_WITHOUT_COUNT, CONTROL);
    }

}
