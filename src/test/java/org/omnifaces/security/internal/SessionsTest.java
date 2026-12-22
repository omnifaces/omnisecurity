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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.Test;

import com.ibm.websphere.servlet.session.UnauthorizedSessionRequestException;

/**
 * A session which a parallel request invalidated, or which the server refuses, counts as no session.
 */
class SessionsTest {

    private static final String NAME = "name";
    private static final long UNTIL_OTHER_WOULD_BE_DONE = 200;

    private final List<String> calls = new ArrayList<>();

    @Test
    void invalidatedSessionCountsAsNone() {
        var request = request(stub(HttpSession.class, (method, args) -> {
            throw new IllegalStateException(method);
        }));
        assertEquals(Optional.empty(), Sessions.find(request, NAME, String.class));
        assertDoesNotThrow(() -> Sessions.remove(request, NAME));
        assertDoesNotThrow(() -> Sessions.setIfAny(request, NAME, "value"));
        assertDoesNotThrow(() -> Sessions.invalidateIfAny(request));
    }

    @Test
    void sessionWhichIsGoneWhileItsIdChangesIsAccepted() {
        assertDoesNotThrow(() -> Sessions.changeIdIfAny(requestWhichFailsOnce(true)));
    }

    @Test
    void sessionWhichKeepsItsIdFails() {
        assertThrows(IllegalStateException.class, () -> Sessions.changeIdIfAny(requestWhichFailsOnce(false)));
    }

    @Test
    void logoutWhoseSessionIsGoneMeanwhileIsRepeatedWithoutSession() {
        assertDoesNotThrow(() -> Sessions.logout(requestWhichFailsOnce(true)));
        assertEquals(List.of("logout", "logout"), calls);
    }

    @Test
    void wrappedFailureOfLogoutWhoseSessionIsGoneMeanwhileIsAcceptedToo() {
        var session = new AtomicReference<>(stub(HttpSession.class));
        var request = stub(HttpServletRequest.class, (method, args) -> {
            if ("logout".equals(method) && session.getAndSet(null) != null) {
                throw new RuntimeException(new IllegalStateException(method));
            }

            return session.get();
        });
        assertDoesNotThrow(() -> Sessions.logout(request));
    }

    @Test
    void failedLogoutOfSessionWhichIsStillThereFails() {
        assertThrows(IllegalStateException.class, () -> Sessions.logout(requestWhichFailsOnce(false)));
        assertEquals(List.of("logout"), calls);
    }

    @Test
    void noSessionIsAccepted() {
        var request = request(null);
        assertEquals(Optional.empty(), Sessions.find(request, NAME, String.class));
        assertDoesNotThrow(() -> Sessions.remove(request, NAME));
        assertDoesNotThrow(() -> Sessions.invalidateIfAny(request));
    }

    @Test
    void attributeOfOtherTypeIsNotFound() {
        var request = request(stub(HttpSession.class, (method, args) -> "value"));
        assertEquals(Optional.of("value"), Sessions.find(request, NAME, String.class));
        assertEquals(Optional.empty(), Sessions.find(request, NAME, Integer.class));
    }

    @Test
    void requestWhichStartedBeforeAnotherOneChangedSessionIdEndsSessionInPlaceOfChangingIdAgain() {
        var attributes = new HashMap<String, Object>();
        var session = stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> {
                calls.add(method);
                yield null;
            }
        });
        var held = requestWithAttributes(session);
        var login = requestWithAttributes(session);
        Sessions.rememberEpoch(held);
        Sessions.rememberEpoch(login);
        Sessions.changeIdIfAny(login);
        Sessions.changeIdIfAny(login);
        assertTrue(Sessions.isOwn(login));
        assertFalse(Sessions.isOwn(held));
        assertEquals(List.of("changeSessionId", "changeSessionId"), calls);
        Sessions.changeIdIfAny(held);
        assertEquals(List.of("changeSessionId", "changeSessionId", "invalidate"), calls);
    }

    @Test
    void requestsChangeIdOneByOne() {
        var attributes = new HashMap<String, Object>();
        var session = stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> {
                calls.add(method);
                yield null;
            }
        });
        var second = requestWithAttributes(session);
        Sessions.rememberEpoch(second);
        var other = new AtomicReference<CompletableFuture<Void>>();
        var requestAttributes = new HashMap<String, Object>();
        var first = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            case "getRequestedSessionId" -> null;
            case "getAttribute" -> requestAttributes.get(args[0]);
            case "setAttribute" -> requestAttributes.put((String) args[0], args[1]);
            case "changeSessionId" -> {
                other.set(CompletableFuture.runAsync(() -> Sessions.changeIdIfAny(second)));
                other.get().copy().completeOnTimeout(null, UNTIL_OTHER_WOULD_BE_DONE, TimeUnit.MILLISECONDS).join();
                yield calls.add(method) ? "new" : null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
        Sessions.rememberEpoch(first);
        Sessions.changeIdIfAny(first);
        other.get().join();
        assertEquals(List.of("changeSessionId", "invalidate"), calls);
    }

    @Test
    void epochChangesAfterId() {
        var session = stub(HttpSession.class, (method, args) -> "setAttribute".equals(method) ? calls.add(method) : null);
        Sessions.changeIdIfAny(requestWithAttributes(session));
        assertEquals(List.of("changeSessionId", "setAttribute"), calls);
    }

    @Test
    void requestWhoseSessionGotOtherIdBeforeItRemembersEpochDoesNotOwnSession() {
        assertTrue(ownsSession("a", "a", false));
        assertTrue(ownsSession("a", "b", true));
        assertTrue(ownsSession("a", null, false));
        assertFalse(ownsSession("a", "b", false));
    }

    @Test
    void sessionWhichAnotherNodeOfClusterTookOverIsOwn() {
        assertTrue(ownsSession("a.node2", "a.node1", false));
        assertTrue(ownsSession("a:clone2", "a:clone1", false));
        assertFalse(ownsSession("a.node1", "b.node1", false));
    }

    @Test
    void sessionWhichIsInvalidatedWhileItsIdIsReadCountsAsOwn() {
        assertTrue(ownsSession(stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> null;
            default -> throw new IllegalStateException(method);
        }), "id"));
    }

    /**
     * Open Liberty refuses a session in which another request logged in.
     */
    @Test
    void sessionWhichServerRefusesIsReplacedByNewOne() {
        var current = new AtomicReference<HttpSession>();
        var login = stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> null;
            case "invalidate" -> {
                calls.add(method);
                current.set(null);
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
        var sessionAttributes = new HashMap<String, Object>();
        var created = stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> sessionAttributes.get(args[0]);
            case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        var refused = new AtomicBoolean();
        var attributes = new HashMap<String, Object>();
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> {
                if (refused.get() && current.get() == login) {
                    throw new UnauthorizedSessionRequestException();
                }

                if (args == null) {
                    current.compareAndSet(null, created);
                }

                yield current.get();
            }
            case "getRequestedSessionId" -> null;
            case "changeSessionId" -> calls.add(method) ? "new" : null;
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        current.set(login);
        Sessions.rememberEpoch(request);
        assertTrue(Sessions.isOwn(request));
        refused.set(true);
        assertFalse(Sessions.isOwn(request));
        assertEquals(Optional.empty(), Sessions.find(request, "name", String.class));
        Sessions.remove(request, "name");
        Sessions.set(request, "name", "value");
        assertEquals(List.of(), calls);
        Sessions.createWithNewId(request, "name", "value");
        assertTrue(Sessions.isOwn(request));
        assertEquals("value", sessionAttributes.get("name"));
        assertEquals(List.of("invalidate", "changeSessionId"), calls);
    }

    @Test
    void logoutInSessionWhichServerRefusesInvalidatesIt() {
        var login = stub(HttpSession.class, (method, args) -> "invalidate".equals(method) ? calls.add(method) : null);
        var refused = new AtomicBoolean();
        var attributes = new HashMap<String, Object>();
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession", "logout" -> {
                if ("logout".equals(method)) {
                    calls.add(method);
                }

                if (calls.contains("invalidate")) {
                    yield null;
                }

                if (refused.get()) {
                    throw new UnauthorizedSessionRequestException();
                }

                yield login;
            }
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> null;
        });
        Sessions.rememberEpoch(request);
        refused.set(true);
        assertDoesNotThrow(() -> Sessions.logout(request));
        assertEquals(List.of("logout", "invalidate", "logout"), calls);
    }

    @Test
    void newIdWithoutValueRemovesAttribute() {
        var sessionAttributes = new HashMap<String, Object>(Map.of("name", "value"));
        var session = stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> sessionAttributes.get(args[0]);
            case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        var request = stub(HttpServletRequest.class, (method, args) -> "getSession".equals(method) ? session : null);
        Sessions.createWithNewId(request, "name", null);
        assertNull(sessionAttributes.get("name"));
    }

    @Test
    void failureToLookUpSessionIsThrown() {
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> throw new UnsupportedOperationException(method);
            case "getAttribute", "setAttribute" -> null;
            default -> throw new AssertionError(method);
        });
        assertThrows(UnsupportedOperationException.class, () -> Sessions.rememberEpoch(request));
        assertThrows(UnsupportedOperationException.class, () -> Sessions.changeIdIfAny(request));
        assertThrows(UnsupportedOperationException.class, () -> Sessions.remove(request, "name"));
        assertThrows(UnsupportedOperationException.class, () -> Sessions.set(request, "name", "value"));
    }

    @Test
    void newSessionGetsNewIdToo() {
        var session = new AtomicReference<HttpSession>();
        var created = stub(HttpSession.class, (method, args) -> null);
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> {
                if (args == null || (boolean) args[0]) {
                    session.compareAndSet(null, created);
                }

                yield session.get();
            }
            case "changeSessionId" -> calls.add(method) ? "new" : null;
            default -> null;
        });
        Sessions.createWithNewId(request, "name", null);
        assertEquals(List.of("changeSessionId"), calls);
    }

    private static boolean ownsSession(String id, String requestedId, boolean isNew) {
        return ownsSession(stub(HttpSession.class, (method, args) -> switch (method) {
            case "getId" -> id;
            case "isNew" -> isNew;
            default -> null;
        }), requestedId);
    }

    private static boolean ownsSession(HttpSession session, String requestedId) {
        var attributes = new HashMap<String, Object>();
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            case "getRequestedSessionId" -> requestedId;
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        Sessions.rememberEpoch(request);
        return Sessions.isOwn(request);
    }

    private HttpServletRequest requestWithAttributes(HttpSession session) {
        var attributes = new HashMap<String, Object>();
        return stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            case "getRequestedSessionId" -> null;
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> {
                calls.add(method);
                yield null;
            }
        });
    }

    private HttpServletRequest requestWhichFailsOnce(boolean sessionIsGone) {
        var session = new AtomicReference<>(stub(HttpSession.class, (method, args) -> null));
        return stub(HttpServletRequest.class, (method, args) -> {
            if ("getSession".equals(method)) {
                return session.get();
            }

            if ("getAttribute".equals(method) || "setAttribute".equals(method)) {
                return null;
            }

            calls.add(method);

            if (calls.size() > 1) {
                return null;
            }

            if (sessionIsGone) {
                session.set(null);
            }

            throw new IllegalStateException(method);
        });
    }

    private static HttpServletRequest request(HttpSession session) {
        return stub(HttpServletRequest.class, (method, args) -> session);
    }

}
