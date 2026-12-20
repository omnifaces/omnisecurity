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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityExternalLoginStore;
import org.omnifaces.security.SecurityOAuthUser;
import org.omnifaces.security.SecurityUser;

/**
 * Two requests which link the same login at the same time: the store refuses one of them, which then uses the link of the other.
 */
class ExternalLoginsTest {

    private static final String PROVIDER = "acme";
    private static final String SUBJECT = "1";
    private static final String DUPLICATE = "duplicate";
    private static final SecurityOAuthUser LOGIN = new SecurityOAuthUser(SUBJECT, "alice@example.com", true);

    private final SecurityUser alice = user("alice");
    private final SecurityUser bob = user("bob");
    private SecurityUser linkedByOtherRequest;
    private boolean linked;
    private boolean forgetsLink;

    @Test
    void sameUserLinkedByOtherRequestIsLinked() {
        linkedByOtherRequest = alice;
        assertTrue(externalLogins().link(alice, PROVIDER, SUBJECT));
    }

    @Test
    void otherUserLinkedByOtherRequestIsNotLinked() {
        linkedByOtherRequest = bob;
        assertFalse(externalLogins().link(alice, PROVIDER, SUBJECT));
    }

    @Test
    void userCreatedByOtherRequestIsReturned() {
        linkedByOtherRequest = bob;
        assertSame(bob, externalLogins().createUser(PROVIDER, LOGIN).orElseThrow());
    }

    @Test
    void failureWithoutOtherRequestPropagates() {
        assertEquals(DUPLICATE, assertThrows(IllegalStateException.class, () -> externalLogins().link(alice, PROVIDER, SUBJECT)).getMessage());
        assertEquals(DUPLICATE, assertThrows(IllegalStateException.class, () -> externalLogins().createUser(PROVIDER, LOGIN)).getMessage());
    }

    @Test
    void createdUserWithoutLinkIsRejected() {
        forgetsLink = true;
        assertTrue(assertThrows(IllegalStateException.class, () -> externalLogins().createUser(PROVIDER, LOGIN)).getMessage().contains("must also link"));
    }

    @SuppressWarnings("unchecked")
    private ExternalLogins externalLogins() {
        SecurityExternalLoginStore<SecurityUser> store = Stubs.stub(SecurityExternalLoginStore.class, (method, args) -> switch (method) {
            case "findByExternalLogin" -> Optional.ofNullable(linked ? linkedByOtherRequest : null);
            case "linkExternalLogin", "createUser" -> {
                if (forgetsLink) {
                    yield Optional.of(alice);
                }

                linked = true;
                throw new IllegalStateException(DUPLICATE);
            }
            default -> throw new UnsupportedOperationException(method);
        });
        return new ExternalLogins() {

            @Override
            SecurityExternalLoginStore<SecurityUser> get() {
                return store;
            }

        };
    }

    private static SecurityUser user(String callerName) {
        return Stubs.stub(SecurityUser.class, (method, args) -> switch (method) {
            case "getCallerName" -> callerName;
            default -> throw new UnsupportedOperationException(method);
        });
    }

}
