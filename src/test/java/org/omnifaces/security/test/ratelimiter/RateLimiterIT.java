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
package org.omnifaces.security.test.ratelimiter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * A {@code SecurityRateLimiter} of the application counts instead of the memory: it gets a key per client, one per given email and one per email of the found
 * user, without the email, and its refusal refuses the login or the link; a refusal by the key of the found user looks like a wrong password, or sends nothing
 * without telling.
 */
public class RateLimiterIT extends OmniSecurityIT {

    private static final String SUCCESS = AuthenticationStatus.SUCCESS.name() + " false";
    private static final String REFUSED = AuthenticationStatus.SEND_FAILURE.name() + " true";
    private static final String FAILED = AuthenticationStatus.SEND_FAILURE.name() + " false";
    private static final String SENT = "true false";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(RateLimiterIT.class);
    }

    @AfterEach
    void forget() {
        post("forget", Map.of());
    }

    @Test
    void limiterGetsKeyPerClientPerEmailAndPerUserWithoutEmail() {
        assertEquals(SUCCESS, login());
        var keys = List.of(get("keys").body().split("\n"));
        assertTrue(keys.stream().anyMatch(key -> key.startsWith("omnisecurity:client:")), keys::toString);
        assertTrue(keys.stream().anyMatch(key -> key.startsWith("omnisecurity:login:")), keys::toString);
        assertTrue(keys.stream().anyMatch(key -> key.startsWith("omnisecurity:login-user:")), keys::toString);
        assertFalse(keys.stream().anyMatch(key -> key.contains("alice") || key.contains("@")), keys::toString);
    }

    @Test
    void refusalByClientOrEmailIsRateLimited() {
        for (var prefix : List.of("omnisecurity:client:", "omnisecurity:login:")) {
            post("refuse", Map.of("prefix", prefix));
            assertEquals(REFUSED, login(), prefix);
        }

        post("refuse", Map.of());
        assertEquals(SUCCESS, login());
    }

    @Test
    void refusalByUserLooksLikeWrongPassword() {
        post("refuse", Map.of("prefix", "omnisecurity:login-user:"));
        assertEquals(FAILED, login());
    }

    @Test
    void limiterGetsKeyPerUserOfLinkWithoutEmail() {
        assertEquals(SENT, send());
        awaitMail(RateLimiterServlet.ALICE);
        var keys = List.of(get("keys").body().split("\n"));
        assertTrue(keys.stream().anyMatch(key -> key.startsWith("omnisecurity:link-user:")), keys::toString);
        assertFalse(keys.stream().anyMatch(key -> key.contains("alice") || key.contains("@")), keys::toString);
    }

    @Test
    void refusalByUserOfLinkSendsNothingWithoutTelling() {
        post("refuse", Map.of("prefix", "omnisecurity:link-user:"));
        assertEquals(SENT, send());
        assertEquals("", awaitNoMail(RateLimiterServlet.ALICE));
    }

    @Test
    void unknownEmailGetsKeyPerUserAsWell() {
        assertEquals(FAILED, login("nobody@example.com"));
        var keys = List.of(get("keys").body().split("\n"));
        assertEquals(1, keys.stream().filter(key -> key.startsWith("omnisecurity:login-user:")).count(), keys::toString);
    }

    private String login() {
        return login(RateLimiterServlet.ALICE);
    }

    private String login(String email) {
        return post("login", Map.of("email", email)).body();
    }

    private String send() {
        return post("send", Map.of("email", RateLimiterServlet.ALICE)).body();
    }

}
