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

import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityProviderStatus;

/**
 * What the session keeps for a login by a provider expires: the authorization, the login which waits to be linked, and the outcome.
 */
class ProviderSessionTest {

    private static final String PROVIDER = "acme";
    private static final String ALICE = "alice";
    private static final Instant PAST = Instant.now().minusSeconds(1);
    private static final Instant FUTURE = Instant.now().plusSeconds(60);

    private final Map<String, Object> attributes = new HashMap<>();

    @Test
    void authorizationExpires() {
        assertTrue(PendingAuthorization.consume(request(), PROVIDER, authorization(FUTURE).start(request())).isPresent());
        assertEquals(Optional.empty(), PendingAuthorization.consume(request(), PROVIDER, authorization(PAST).start(request())));
        assertTrue(attributes.isEmpty(), attributes::toString);
    }

    @Test
    void loginWhichWaitsToBeLinkedExpires() {
        link(FUTURE).save(request());
        assertTrue(PendingProviderLink.findOffered(request()).isPresent());
        link(PAST).save(request());
        assertEquals(Optional.empty(), PendingProviderLink.findOffered(request()));
    }

    @Test
    void outcomeExpires() {
        for (var expires : new Instant[] { FUTURE, PAST }) {
            attributes.put(ProviderOutcome.class.getName(), new ProviderOutcome(SecurityProviderStatus.LINKED, expires));
            assertEquals(expires == FUTURE, ProviderOutcome.consume(request()).isPresent());
        }
    }

    @Test
    void textOfWaitingLoginHidesVerifierAndEmail() {
        assertEquals("PendingAuthorization[" + PROVIDER + "]", authorization(FUTURE).toString());
        assertEquals("PendingProviderLink[" + PROVIDER + "]", link(FUTURE).toString());
    }

    private static PendingAuthorization authorization(Instant expires) {
        return new PendingAuthorization(PROVIDER, "verifier", false, null, null, null, null, expires);
    }

    private static PendingProviderLink link(Instant expires) {
        return new PendingProviderLink(PROVIDER, "1", "alice@example.com", ALICE, true, expires);
    }

    private HttpServletRequest request() {
        var session = Stubs.stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            case "removeAttribute" -> attributes.remove(args[0]);
            case "getAttributeNames" -> Collections.enumeration(attributes.keySet());
            default -> throw new UnsupportedOperationException(method);
        });
        return Stubs.stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            case "getRemoteUser" -> ALICE;
            default -> throw new UnsupportedOperationException(method);
        });
    }

}
