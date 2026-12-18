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
package org.omnifaces.security.test.mfanotokenstore;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.app.TokenService;
import org.omnifaces.security.test.app.TokensServlet;

/**
 * Without a {@code SecurityTokenStore} for the recovery codes, nobody gets a secret to scan.
 */
public class MfaNoTokenStoreIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(MfaNoTokenStoreIT.class).deleteClasses(TokenService.class, TokensServlet.class);
    }

    @Test
    void setupNeedsTokenStore() {
        var response = post("setup", Map.of()).body();
        assertTrue(response.contains("SecurityTokenStore"), response);
    }

}
