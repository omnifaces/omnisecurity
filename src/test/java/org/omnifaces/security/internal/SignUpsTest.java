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
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeoutException;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserCreator;
import org.omnifaces.security.SecurityUserStore;

class SignUpsTest {

    private static final String EMAIL = "alice@example.com";
    private static final String PASSWORD = "secret";
    private static final String HASH = "hash";
    private static final String CHECK_VERIFICATION = "check " + LinkKind.EMAIL_VERIFICATION;
    private static final String CHECK_RESET = "check " + LinkKind.PASSWORD_RESET;
    private static final String COUNT = "count EMAIL_VERIFICATION " + EMAIL;
    private static final String CHECK_IN_USE = "isEmailInUse " + EMAIL;
    private static final String CREATE = "create " + EMAIL + " " + HASH;
    private static final String SEND_VERIFICATION = "send to new user " + EMAIL;
    private static final String SEND_RESET = "send " + LinkKind.PASSWORD_RESET + " " + EMAIL;

    private final List<String> calls = new ArrayList<>();
    private final SignUps signUps = new SignUps();
    private boolean inUse;
    private boolean allowed = true;
    private RuntimeException notSendable;
    private RuntimeException findFailure;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void inject() {
        var userStores = new UserStores();
        SecurityUserStore<SecurityUser> userStore = stub(SecurityUserStore.class, (method, args) -> {
            calls.add(method + " " + args[0]);

            if (findFailure != null) {
                throw findFailure;
            }

            return inUse;
        });
        var tokenStores = new TokenStores();
        Stubs.inject(tokenStores, "tokenStore", new FirstUse<>(Optional::empty));
        Stubs.inject(userStores, "tokenStores", tokenStores);
        Stubs.inject(userStores, "userStore", new FirstUse<>(() -> userStore));
        Stubs.inject(signUps, "userStores", userStores);
        Stubs.inject(signUps, "passwordHashing", new PasswordHashing() {

            @Override
            public String hash(String password) {
                calls.add(HASH);
                return HASH;
            }

        });
        Stubs.inject(signUps, "tokenLinks", new TokenLinks() {

            @Override
            public void requireSendable(LinkKind kind) {
                calls.add("check " + kind);

                if (notSendable != null) {
                    throw notSendable;
                }
            }

            @Override
            boolean allowsSend(LinkKind kind, String email) {
                calls.add("count " + kind + " " + email);
                return allowed;
            }

            @Override
            void sendCounted(LinkKind kind, String email) {
                calls.add("send " + kind + " " + email);
            }

            @Override
            void sendToNewUser(String email) {
                calls.add("send to new user " + email);
            }

        });
    }

    @Test
    void newUserIsStoredByNormalizedEmailAndGetsVerificationLink() {
        assertTrue(signUp(" Alice@Example.COM ", PASSWORD, creator(true)));
        assertEquals(List.of(CHECK_VERIFICATION, CHECK_RESET, COUNT, HASH, CHECK_IN_USE, CREATE, SEND_VERIFICATION), calls);
    }

    @Test
    void emailInUseCostsHashAndGetsResetLinkWithoutCreatingUser() {
        inUse = true;
        assertTrue(signUp(EMAIL, PASSWORD, creator(true)));
        assertEquals(List.of(CHECK_VERIFICATION, CHECK_RESET, COUNT, HASH, CHECK_IN_USE, SEND_RESET), calls);
    }

    @Test
    void rateLimitRefusesBeforeHashing() {
        allowed = false;
        assertFalse(signUp(EMAIL, PASSWORD, creator(true)));
        assertEquals(List.of(CHECK_VERIFICATION, CHECK_RESET, COUNT), calls);
    }

    @Test
    void refusedByCreatorGetsNoMail() {
        assertTrue(signUp(EMAIL, PASSWORD, creator(false)));
        assertEquals(CREATE, calls.get(calls.size() - 1));
    }

    @Test
    void emailStoredByAnotherRequestMeanwhileGetsResetLinkAndLogsFailureWithoutEmail() {
        var warnings = RecordedLog.of(SignUps.class, () -> assertTrue(signUp(EMAIL, PASSWORD, (email, passwordHash) -> {
            inUse = true;
            throw new IllegalStateException(email);
        })));
        assertEquals(List.of(CHECK_VERIFICATION, CHECK_RESET, COUNT, HASH, CHECK_IN_USE, CHECK_IN_USE, SEND_RESET), calls);
        assertEquals(1, warnings.size());
        assertTrue(warnings.get(0).endsWith(IllegalStateException.class.getName()), warnings::toString);
        assertFalse(warnings.get(0).contains(EMAIL), warnings::toString);
    }

    @Test
    void missingCreatorIsRefusedFirst() {
        assertThrows(NullPointerException.class, () -> signUp(EMAIL, PASSWORD, null));
        assertEquals(List.of(), calls);
    }

    @Test
    void checkedExceptionOfCreatorIsHandledAsAnyOther() {
        RecordedLog.of(SignUps.class, () -> assertTrue(signUp(EMAIL, PASSWORD, (email, passwordHash) -> {
            inUse = true;
            Stubs.<RuntimeException>throwUndeclared(new TimeoutException());
            return true;
        })));
        assertEquals(SEND_RESET, calls.get(calls.size() - 1));
    }

    @Test
    void failureOfCreatorPropagatesWithoutMail() {
        var failure = new IllegalStateException("database");
        assertSame(failure, assertThrows(IllegalStateException.class, () -> signUp(EMAIL, PASSWORD, (email, passwordHash) -> {
            throw failure;
        })));
        assertEquals(CHECK_IN_USE, calls.get(calls.size() - 1));
    }

    @Test
    void failureOfSecondLookupIsSuppressedByFailureOfCreator() {
        var failure = new IllegalStateException("create");
        assertSame(failure, assertThrows(IllegalStateException.class, () -> signUp(EMAIL, PASSWORD, (email, passwordHash) -> {
            findFailure = new IllegalStateException("find");
            throw failure;
        })));
        assertSame(findFailure, failure.getSuppressed()[0]);
    }

    @Test
    void linksWhichCannotBeSentFailBeforeAnythingIsCountedOrStored() {
        notSendable = new IllegalStateException("no mailer");
        assertSame(notSendable, assertThrows(IllegalStateException.class, () -> signUp(EMAIL, PASSWORD, creator(true))));
        assertEquals(List.of(CHECK_VERIFICATION), calls);
    }

    @Test
    void invalidEmailOrPasswordIsRefusedFirst() {
        for (var email : new String[] { null, "", " ", "alice", "@example.com", "alice@", "a lice@example.com" }) {
            assertThrows(IllegalArgumentException.class, () -> signUp(email, PASSWORD, creator(true)), email);
        }

        for (var password : new String[] { null, "", "x".repeat(PasswordRules.MAX_CHARS + 1) }) {
            assertThrows(IllegalArgumentException.class, () -> signUp(EMAIL, password, creator(true)));
        }

        assertEquals(List.of(), calls);
    }

    private boolean signUp(String email, String password, SecurityUserCreator creator) {
        return signUps.signUp(email, password, creator);
    }

    private SecurityUserCreator creator(boolean creates) {
        return (email, passwordHash) -> {
            calls.add("create " + email + " " + passwordHash);
            return creates;
        };
    }

}
