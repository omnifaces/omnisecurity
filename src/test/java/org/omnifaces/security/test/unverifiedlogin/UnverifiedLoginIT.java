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
package org.omnifaces.security.test.unverifiedlogin;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.omnifaces.security.test.unverifiedlogin.TestUsers.PASSWORD;
import static org.omnifaces.security.test.unverifiedlogin.TestUsers.UNVERIFIED;

import java.net.URI;
import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * With {@code emailVerificationRequired = "false"}, no login needs a verified email: not by password, not by magic link, and not by remember me.
 */
public class UnverifiedLoginIT extends OmniSecurityIT {

    private static final String TOKEN_PARAMETER = "token=";
    private static final String WHOAMI = "user/whoami";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(UnverifiedLoginIT.class);
    }

    @Test
    void unverifiedEmailLogsInByPassword() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", UNVERIFIED, "password", PASSWORD)).body());
    }

    @Test
    void unverifiedEmailGetsMagicLinkAndLogsInByIt() {
        var link = URI.create(post("magiclink", Map.of("email", UNVERIFIED)).body());
        var token = link.getRawQuery().substring(TOKEN_PARAMETER.length());
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("status", Map.of("token", token)).body());
    }

    @Test
    void unverifiedEmailLogsInByRememberMe() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", UNVERIFIED, "password", PASSWORD, "rememberMe", "true")).body());
        expireSession();
        assertEquals(UNVERIFIED, get(WHOAMI).body());
    }

    @Test
    void unverifiedEmailWithWrongPasswordFails() {
        assertEquals(AuthenticationStatus.SEND_FAILURE.name(), post("login", Map.of("email", UNVERIFIED, "password", "wrong")).body());
    }

}
