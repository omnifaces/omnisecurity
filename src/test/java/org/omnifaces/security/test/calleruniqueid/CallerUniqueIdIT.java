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
package org.omnifaces.security.test.calleruniqueid;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.EMAIL;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.ID;
import static org.omnifaces.security.test.calleruniqueid.IdUserStore.PASSWORD;

import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * A user whose {@code getCallerUniqueId()} differs from its email logs in by email, gets the caller unique ID as principal, and is found back by it. Without a
 * {@code SecurityTokenStore}, a login with remember me fails before it logs in, and a remember me cookie does not log in.
 */
public class CallerUniqueIdIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchive(CallerUniqueIdIT.class);
    }

    @Test
    void loginByEmailGivesCallerUniqueIdAsPrincipal() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", EMAIL, "password", PASSWORD)).body());
        assertEquals(ID + " " + EMAIL, get("whoami").body());
    }

    @Test
    void asyncDispatchFindsUser() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("login", Map.of("email", EMAIL, "password", PASSWORD)).body());
        assertEquals(ID + " " + EMAIL, get("async").body());
    }

    @Test
    void loginWithRememberMeWithoutTokenStoreFails() {
        var response = post("login", Map.of("email", EMAIL, "password", PASSWORD, "rememberMe", "true"));
        assertTrue(response.body().contains("SecurityTokenStore"), response.body());
        assertEquals("null null", get("whoami").body());
    }

    @Test
    void rememberMeCookieWithoutTokenStoreDoesNotLogIn() {
        addCookie(REMEMBER_ME_COOKIE, "unknown");
        var response = get("whoami");
        assertEquals("null null", response.body());
        assertRemovesCookie(response, REMEMBER_ME_COOKIE);
    }

}
