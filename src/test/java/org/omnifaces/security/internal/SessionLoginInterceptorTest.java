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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import jakarta.interceptor.InvocationContext;
import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.authentication.mechanism.http.AuthenticationParameters;
import jakarta.security.enterprise.authentication.mechanism.http.HttpAuthenticationMechanism;
import jakarta.security.enterprise.authentication.mechanism.http.HttpMessageContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityUserStore;

/**
 * A logout deletes the remember me token while the session still has its login, and forgets that login after it, also when the deletion fails: a parallel
 * request which finds no login in the session would use the remember me cookie, and get a new token.
 */
class SessionLoginInterceptorTest {

    private static final String KEY = SessionLoginInterceptor.class.getName();

    private final Map<String, Object> sessionAttributes = new HashMap<>();
    private boolean loggedInDuringLogout;
    private boolean failing;

    @Test
    void logoutForgetsLoginOfSessionAfterRememberMe() throws Exception {
        logout();
        assertEquals(true, loggedInDuringLogout);
        assertEquals(Map.of(), sessionAttributes);
    }

    @Test
    void failingLogoutForgetsLoginOfSession() {
        failing = true;
        assertThrows(IllegalStateException.class, this::logout);
        assertEquals(Map.of(), sessionAttributes);
    }

    @Test
    void loginOfCallerWhichUserStoreDoesNotKnowIsNotKept() throws Exception {
        var userStores = new UserStores();
        SecurityUserStore<?> store = stub(SecurityUserStore.class, (method, args) -> Optional.empty());
        Stubs.inject(userStores, "userStore", new FirstUse<>(() -> store));
        var interceptor = new SessionLoginInterceptor();
        Stubs.inject(interceptor, "userStores", userStores);
        var session = stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> sessionAttributes.get(args[0]);
            case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            case "getAttribute", "setAttribute", "changeSessionId" -> null;
            default -> throw new UnsupportedOperationException(method);
        });
        var context = stub(HttpMessageContext.class, (method, args) -> switch (method) {
            case "getRequest" -> request;
            case "getAuthParameters" -> AuthenticationParameters.withParams().newAuthentication(true);
            case "getCallerPrincipal" -> new CallerPrincipal("bob");
            default -> throw new UnsupportedOperationException(method);
        });
        var validateRequest = HttpAuthenticationMechanism.class
            .getMethod("validateRequest", HttpServletRequest.class, HttpServletResponse.class, HttpMessageContext.class);
        var invocation = stub(InvocationContext.class, (method, args) -> switch (method) {
            case "getMethod" -> validateRequest;
            case "getParameters" -> new Object[] { request, null, context };
            case "proceed" -> AuthenticationStatus.SUCCESS;
            default -> throw new UnsupportedOperationException(method);
        });
        var warnings = RecordedLog
            .of(SessionLoginInterceptor.class, () -> assertEquals(AuthenticationStatus.SUCCESS, interceptor.intercept(invocation)));
        assertEquals(1, warnings.size(), warnings::toString);
        assertFalse(sessionAttributes.containsKey(KEY));
    }

    private void logout() throws Exception {
        sessionAttributes.put(KEY, new SessionLoginInterceptor.Login("alice", Set.of(), "stamp", null, false));
        var session = stub(HttpSession.class, (method, args) -> switch (method) {
            case "removeAttribute" -> sessionAttributes.remove(args[0]);
            default -> throw new UnsupportedOperationException(method);
        });
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            default -> throw new UnsupportedOperationException(method);
        });
        var context = stub(HttpMessageContext.class, (method, args) -> switch (method) {
            case "getRequest" -> request;
            default -> throw new UnsupportedOperationException(method);
        });
        var cleanSubject = HttpAuthenticationMechanism.class
            .getMethod("cleanSubject", HttpServletRequest.class, HttpServletResponse.class, HttpMessageContext.class);
        new SessionLoginInterceptor().intercept(stub(InvocationContext.class, (method, args) -> switch (method) {
            case "getMethod" -> cleanSubject;
            case "getParameters" -> new Object[] { request, null, context };
            case "proceed" -> {
                loggedInDuringLogout = sessionAttributes.containsKey(KEY);

                if (failing) {
                    throw new IllegalStateException(method);
                }

                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        }));
    }

}
