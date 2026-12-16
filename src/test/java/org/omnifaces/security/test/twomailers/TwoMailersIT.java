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
package org.omnifaces.security.test.twomailers;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.magiclink.TestUsers.ALICE;

import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.magiclinkautologin.SendServlet;

/**
 * Tests that sending a magic link fails in the calling thread when the application has more than one {@code SecurityMailer}.
 */
public class TwoMailersIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(TwoMailersIT.class).addClass(SendServlet.class);
    }

    @Test
    void sendMagicLinkWithTwoMailersFailsInCallingThread() {
        assertTrue(post("send", Map.of("email", ALICE)).body().contains("one CDI bean which implements SecurityMailer"));
    }

}
