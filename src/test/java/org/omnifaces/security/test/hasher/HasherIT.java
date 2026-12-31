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
package org.omnifaces.security.test.hasher;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.hasher.TestUsers.FORMER;
import static org.omnifaces.security.test.hasher.TestUsers.LEGACY;
import static org.omnifaces.security.test.hasher.TestUsers.LONG_PASSWORD;
import static org.omnifaces.security.test.hasher.TestUsers.PASSWORD;
import static org.omnifaces.security.test.hasher.TestUsers.UNSTORABLE;

import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * A {@code SecurityPasswordHasher} bean of the application replaces the hasher of OmniSecurity, and a hash which it reports as outdated is replaced on login,
 * as is a hash which a {@code SecurityLegacyPasswordHasher} bean supports.
 */
public class HasherIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(HasherIT.class);
    }

    @Test
    void applicationHasherReplacesDefault() {
        assertEquals(new TestPasswordHasher().hash(PASSWORD), get("passwordhash?password=" + PASSWORD).body());
    }

    @Test
    void loginRehashesHashWhichApplicationHasherReportsOutdated() {
        assertEquals(TestPasswordHasher.former(PASSWORD), get("passwordhash?email=" + FORMER).body());
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("hasher", Map.of("email", FORMER, "password", PASSWORD)).body());
        assertEquals(new TestPasswordHasher().hash(PASSWORD), get("passwordhash?email=" + FORMER).body());
    }

    @Test
    void loginReplacesLegacyHash() {
        assertTrue(get("passwordhash?email=" + LEGACY).body().startsWith("PBKDF2With"));
        assertNotEquals(AuthenticationStatus.SUCCESS.name(), post("hasher", Map.of("email", LEGACY, "password", "wrong")).body());
        assertTrue(get("passwordhash?email=" + LEGACY).body().startsWith("PBKDF2With"));
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("hasher", Map.of("email", LEGACY, "password", PASSWORD)).body());
        assertEquals(new TestPasswordHasher().hash(PASSWORD), get("passwordhash?email=" + LEGACY).body());
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("hasher", Map.of("email", LEGACY, "password", PASSWORD)).body());
    }

    @Test
    void loginSucceedsWhenStoringRehashFails() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("hasher", Map.of("email", UNSTORABLE, "password", LONG_PASSWORD)).body());
        assertEquals(TestPasswordHasher.former(LONG_PASSWORD), get("passwordhash?email=" + UNSTORABLE).body());
    }

}
