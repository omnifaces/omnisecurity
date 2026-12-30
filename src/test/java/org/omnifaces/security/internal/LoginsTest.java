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
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;
import jakarta.security.enterprise.SecurityContext;
import jakarta.security.enterprise.credential.UsernamePasswordCredential;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * The status of a login is what happened, also when the {@code SecurityContext} of the server reports another one.
 */
class LoginsTest {

    private final Map<String, Object> attributes = new HashMap<>();
    private final Logins logins = new Logins();
    private AuthenticationStatus reported;
    private boolean committed;

    private final HttpServletRequest request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
        case "getSession", "getRequestedSessionId", "getRemoteUser", "getUserPrincipal", "removeAttribute" -> null;
        case "getAttribute" -> attributes.get(args[0]);
        case "setAttribute" -> attributes.put((String) args[0], args[1]);
        default -> throw new UnsupportedOperationException(method);
    });

    private final HttpServletResponse response = stub(HttpServletResponse.class, (method, args) -> switch (method) {
        case "isCommitted" -> committed;
        default -> throw new UnsupportedOperationException(method);
    });

    @BeforeEach
    void setUp() {
        Stubs.inject(logins, "securityContext", stub(SecurityContext.class, (method, args) -> reported));
        Stubs.inject(logins, "mfa", new Mfa());
        Stubs.inject(logins, "rememberMeStore", new RememberMeStore() {

            @Override
            void removeOwnLoginTokens() {
                // There are none.
            }

        });
    }

    @Test
    void failureWithCommittedResponseIsContinued() throws Exception {
        reported = AuthenticationStatus.SEND_FAILURE;
        assertLogin(AuthenticationStatus.SEND_FAILURE);
        committed = true;
        assertLogin(AuthenticationStatus.SEND_CONTINUE);
    }

    @Test
    void successWithoutCallerIsFailure() throws Exception {
        reported = AuthenticationStatus.SUCCESS;
        assertLogin(AuthenticationStatus.SEND_FAILURE);
    }

    @Test
    void failureOfLogoutIsThrown() {
        var failure = new ServletException();
        var failing = new HttpServletRequestWrapper(request) {

            @Override
            public void logout() throws ServletException {
                throw failure;
            }

        };
        var chain = new CurrentExchange(true);
        var exception = assertThrows(IllegalStateException.class, () -> chain.doFilter(failing, response, (current, answer) -> logins.logout()));
        assertSame(failure, exception.getCause());
    }

    private void assertLogin(AuthenticationStatus expected) throws Exception {
        var credential = new UsernamePasswordCredential("alice", "secret");
        var statuses = new ArrayList<AuthenticationStatus>();
        new CurrentExchange(true).doFilter(request, response, (current, answer) -> statuses.add(logins.login(credential, false)));
        assertEquals(List.of(expected), statuses);
    }

}
