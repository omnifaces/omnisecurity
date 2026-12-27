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
package org.omnifaces.security.internal;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityUser;

/**
 * A login waits in the session for its second step until it expires, is forgotten, or a user is logged in.
 */
class PendingLoginTest {

    private static final String ALICE = "alice";
    private static final String SECRET = "secret";

    private final Map<String, Object> attributes = new HashMap<>();
    private String remoteUser;

    @Test
    void waitsUntilForgotten() {
        PendingLogin.start(request(), user(), true, true, Duration.ofMinutes(1));
        assertEquals(Optional.of(ALICE), PendingLogin.find(request()).map(PendingLogin::callerUniqueId));
        PendingLogin.forget(request());
        assertEquals(Optional.empty(), PendingLogin.find(request()));
    }

    @Test
    void expires() {
        PendingLogin.start(request(), user(), true, true, Duration.ZERO);
        assertEquals(Optional.empty(), PendingLogin.find(request()));
    }

    @Test
    void doesNotWaitWhileUserIsLoggedIn() {
        PendingLogin.start(request(), user(), true, true, Duration.ofMinutes(1));
        remoteUser = ALICE;
        assertEquals(Optional.empty(), PendingLogin.find(request()));
    }

    @Test
    void doesNotWaitForRequestWhichStartedBeforeIt() {
        var held = request();
        Sessions.rememberEpoch(held);
        PendingLogin.start(request(), user(), true, true, Duration.ofMinutes(1));
        assertTrue(PendingLogin.find(request()).isPresent());
        assertEquals(Optional.empty(), PendingLogin.find(held));
    }

    private HttpServletRequest request() {
        var requestAttributes = new HashMap<String, Object>();
        var session = Stubs.stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            case "removeAttribute" -> attributes.remove(args[0]);
            default -> throw new UnsupportedOperationException(method);
        });
        return Stubs.stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            case "getRequestedSessionId" -> null;
            case "getRemoteUser" -> remoteUser;
            case "changeSessionId", "removeAttribute" -> null;
            case "getAttribute" -> requestAttributes.get(args[0]);
            case "setAttribute" -> requestAttributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
    }

    private static SecurityUser user() {
        return Stubs.stub(SecurityUser.class, (method, args) -> switch (method) {
            case "getCallerUniqueId" -> ALICE;
            case "getTotpSecret", "getPasswordHash" -> SECRET;
            default -> throw new UnsupportedOperationException(method);
        });
    }

}
