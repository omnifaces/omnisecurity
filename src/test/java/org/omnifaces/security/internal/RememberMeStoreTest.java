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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;

/**
 * A remember me token logs in, and is rotated, with the max age as expiry, by the request whose update changed it; a request whose update lost takes it as
 * rotated token, so it does not log in when it was deleted meanwhile. A rotated token logs in within its grace minute, also when its rotation lies seconds in
 * the future, and is taken as stolen after it, or when its rotation lies more than the grace in the future because the max age was lowered since: then all
 * remember me tokens of its user are deleted. An unknown token does not log in.
 */
class RememberMeStoreTest {

    private static final String HASH = "hash";
    private static final Duration MAX_AGE = Duration.ofDays(30);
    private static final Duration WITHIN_GRACE = Duration.ofSeconds(59);
    private static final Duration PAST_GRACE = Duration.ofSeconds(61);
    private static final Duration CLOCK_DIFFERENCE = Duration.ofSeconds(5);

    private final SecurityUser user = stub(SecurityUser.class, (method, args) -> switch (method) {
        case "getCallerName" -> "alice";
        default -> throw new UnsupportedOperationException(method);
    });
    private final List<String> calls = new ArrayList<>();
    private Instant updatedExpires;
    private final Map<String, Object> attributes = new HashMap<>();
    private final HttpServletRequest request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
        case "getAttribute" -> attributes.get(args[0]);
        case "setAttribute" -> attributes.put((String) args[0], args[1]);
        default -> throw new UnsupportedOperationException(method);
    });

    @Test
    void tokenWhoseUpdateWinsLogsInAndRotates() {
        var start = Instant.now();
        assertEquals(Optional.of(user), validate(store(token(start.plus(MAX_AGE)), null, true)));
        var end = Instant.now();
        assertEquals(Optional.of(user), RememberMeStore.getRotating(request));
        assertEquals(List.of("update " + HASH + " " + SecurityTokenType.REMEMBER_ME_ROTATED), calls);
        assertFalse(updatedExpires.isBefore(start.plus(MAX_AGE)), updatedExpires::toString);
        assertFalse(updatedExpires.isAfter(end.plus(MAX_AGE)), updatedExpires::toString);
    }

    @Test
    void tokenWhoseUpdateLosesLogsInAsRotatedTokenWithoutRotating() {
        assertEquals(Optional.of(user), validate(store(token(Instant.now().plus(MAX_AGE)), token(rotatedAgo(Duration.ZERO)), false)));
        assertEquals(Optional.empty(), RememberMeStore.getRotating(request));
    }

    @Test
    void tokenDeletedBeforeItsUpdateDoesNotLogIn() {
        assertEquals(Optional.empty(), validate(store(token(Instant.now().plus(MAX_AGE)), null, false)));
        assertEquals(Optional.empty(), RememberMeStore.getRotating(request));
    }

    @Test
    void rotatedTokenWhoseRotationLiesSecondsInFutureLogsIn() {
        assertEquals(Optional.of(user), validate(store(null, token(rotatedAgo(CLOCK_DIFFERENCE.negated())), true)));
        assertEquals(List.of(), calls);
    }

    @Test
    void rotatedTokenWithinGraceLogsInWithoutRotating() {
        assertEquals(Optional.of(user), validate(store(null, token(rotatedAgo(WITHIN_GRACE)), true)));
        assertEquals(Optional.empty(), RememberMeStore.getRotating(request));
        assertEquals(List.of(), calls);
    }

    @Test
    void rotatedTokenPastGraceDeletesAllRememberMeTokensOfUser() {
        assertEquals(Optional.empty(), validate(store(null, token(rotatedAgo(PAST_GRACE)), true)));
        assertRememberMeTokensDeleted();
    }

    @Test
    void rotatedTokenWhoseRotationLiesInFutureByLoweredMaxAgeDeletesAllRememberMeTokensOfUser() {
        assertEquals(Optional.empty(), validate(store(null, token(rotatedAgo(PAST_GRACE.negated())), true)));
        assertRememberMeTokensDeleted();
    }

    @Test
    void unknownTokenDoesNotLogIn() {
        assertEquals(Optional.empty(), validate(store(null, null, true)));
        assertEquals(List.of(), calls);
    }

    private Optional<SecurityUser> validate(SecurityTokenStore<SecurityUser> store) {
        return RememberMeStore.validate(store, request, HASH, MAX_AGE);
    }

    private void assertRememberMeTokensDeleted() {
        assertEquals(
            List.of(
                "deleteStale " + SecurityTokenType.REMEMBER_ME, "deleteStale " + SecurityTokenType.REMEMBER_ME_ROTATED,
                "deleteStale " + SecurityTokenType.REMEMBER_ME
            ),
            calls
        );
        assertTrue(attributes.isEmpty(), attributes::toString);
    }

    @SuppressWarnings("unchecked")
    private SecurityToken<SecurityUser> token(Instant expires) {
        return stub(SecurityToken.class, (method, args) -> switch (method) {
            case "getUser" -> user;
            case "getExpires" -> expires;
            default -> throw new UnsupportedOperationException(method);
        });
    }

    /**
     * Returns a store which finds the given token by type {@code REMEMBER_ME}, the given rotated token by type {@code REMEMBER_ME_ROTATED}, and whose update
     * returns the given result. A {@code null} token is not found.
     */
    @SuppressWarnings("unchecked")
    private SecurityTokenStore<SecurityUser> store(SecurityToken<SecurityUser> token, SecurityToken<SecurityUser> rotated, boolean updates) {
        return stub(SecurityTokenStore.class, (method, args) -> switch (method) {
            case "find" -> Optional.ofNullable(args[1] == SecurityTokenType.REMEMBER_ME ? token : rotated);
            case "update" -> {
                calls.add("update " + args[0] + " " + args[1]);
                updatedExpires = (Instant) args[2];
                yield updates;
            }
            case "deleteStale" -> {
                assertSame(user, args[0]);
                calls.add("deleteStale " + args[1]);
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the expiry of a token which was rotated the given duration ago.
     */
    private static Instant rotatedAgo(Duration ago) {
        return Instant.now().minus(ago).plus(MAX_AGE);
    }

}
