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
package org.omnifaces.security.test.providernofaces;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.EMAIL;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.ID;

import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.ProviderMock;
import org.omnifaces.security.test.calleruniqueid.IdUserStore;

/**
 * Login by a provider in an application without Faces, also on a server without Faces, and without {@code SecurityTokenStore} and {@code SecurityMailer}. The
 * callback path is a custom one.
 */
public class ProviderNoFacesIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return addPackage(createWebArchive(ProviderNoFacesIT.class), IdUserStore.class.getPackage());
    }

    @Test
    void providerLogsIn() {
        try (var mock = new ProviderMock()) {
            var callback = mock.logIn(post("start", Map.of()).body(), "{\"sub\":\"" + ID + "\"}");
            assertTrue(callback.startsWith("login/custom/callback?"), callback);
            assertEquals(TestConfig.LANDING_PAGE, redirectPath(get(callback)));
            assertEquals(ID + " " + EMAIL, get("whoami").body());
            assertEquals(TestConfig.LOGIN_PAGE, redirectPath(get(callback)));
        }
    }

}
