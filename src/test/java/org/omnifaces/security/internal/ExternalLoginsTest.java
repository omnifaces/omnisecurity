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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeoutException;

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
        assertEquals(ExternalLogins.Outcome.ALREADY_LINKED, externalLogins().link(alice, PROVIDER, SUBJECT));
    }

    @Test
    void otherUserLinkedByOtherRequestIsNotLinked() {
        linkedByOtherRequest = bob;
        assertEquals(ExternalLogins.Outcome.LINKED_TO_OTHER, externalLogins().link(alice, PROVIDER, SUBJECT));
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
    void loginLinkedByOtherRequestIsUsedWhenStoreThrowsCheckedException() {
        linkedByOtherRequest = alice;
        assertEquals(ExternalLogins.Outcome.ALREADY_LINKED, externalLogins(new UncommittableStore()).link(alice, PROVIDER, SUBJECT));
        linked = false;
        assertSame(alice, externalLogins(new UncommittableStore()).createUser(PROVIDER, LOGIN).orElseThrow());
    }

    @Test
    void checkedExceptionWithoutOtherRequestPropagates() {
        assertThrows(TimeoutException.class, () -> externalLogins(new UncommittableStore()).link(alice, PROVIDER, SUBJECT));
        assertThrows(TimeoutException.class, () -> externalLogins(new UncommittableStore()).createUser(PROVIDER, LOGIN));
    }

    @Test
    void createdUserWithoutLinkIsRejected() {
        forgetsLink = true;
        assertTrue(assertThrows(IllegalStateException.class, () -> externalLogins().createUser(PROVIDER, LOGIN)).getMessage().contains("must also link"));
    }

    /**
     * Its transactions fail to commit by a checked exception.
     */
    private class UncommittableStore implements SecurityExternalLoginStore<SecurityUser> {

        @Override
        public Optional<SecurityUser> findByExternalLogin(String provider, String subject) {
            return Optional.ofNullable(linked ? linkedByOtherRequest : null);
        }

        @Override
        public List<String> findProviders(SecurityUser user) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Optional<SecurityUser> createUser(String provider, SecurityOAuthUser login) {
            failToCommit();
            return Optional.empty();
        }

        @Override
        public void linkExternalLogin(SecurityUser user, String provider, String subject) {
            failToCommit();
        }

        @Override
        public void unlinkExternalLogin(SecurityUser user, String provider) {
            throw new UnsupportedOperationException();
        }

        private void failToCommit() {
            linked = true;
            Stubs.<RuntimeException>throwUndeclared(new TimeoutException());
        }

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
        return externalLogins(store);
    }

    private static ExternalLogins externalLogins(SecurityExternalLoginStore<SecurityUser> store) {
        return new ExternalLogins() {

            @Override
            SecurityExternalLoginStore<SecurityUser> get() {
                return store;
            }

        };
    }

    private static SecurityUser user(String callerUniqueId) {
        return Stubs.stub(SecurityUser.class, (method, args) -> switch (method) {
            case "getCallerUniqueId" -> callerUniqueId;
            default -> throw new UnsupportedOperationException(method);
        });
    }

}
