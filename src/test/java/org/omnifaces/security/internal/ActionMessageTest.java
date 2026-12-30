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
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.HashMap;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityMessage;
import org.omnifaces.security.SecurityMessages;
import org.omnifaces.security.SecurityProviderStatus;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserCreator;

/**
 * Of several actions in one request, the last one decides the message.
 */
class ActionMessageTest {

    private static final String FORGOTTEN = "All your devices are forgotten.";

    private final SecurityUser user = stub(SecurityUser.class, (method, args) -> null);
    private final SecurityAuthenticator authenticator = new SecurityAuthenticator();
    private SecuritySettings settings;
    private RuntimeException failure;

    @BeforeEach
    void inject() {
        Stubs.inject(authenticator, "rememberMeStore", new RememberMeStore() {

            @Override
            public void forget(SecurityUser user) {
                if (failure != null) {
                    throw failure;
                }
            }

        });
        Stubs.inject(authenticator, "logins", new Logins() {

            @Override
            public void logout() {
                // Leaves the request alone.
            }

        });
        Stubs.inject(authenticator, "signUps", new SignUps() {

            @Override
            public boolean signUp(String email, String password, SecurityUserCreator creator) {
                return true;
            }

        });
    }

    @AfterEach
    void unregister() {
        if (settings != null) {
            settings.unregister();
        }
    }

    @Test
    void actionWithoutMessageForgetsEarlierOne() throws Exception {
        inRequest(() -> {
            authenticator.forgetRememberMe(user);
            assertEquals(Optional.of(FORGOTTEN), text());
            authenticator.signUp(null, null, null);
            assertEquals(Optional.empty(), text());
        });
    }

    @Test
    void actionWhichThrowsForgetsEarlierMessage() throws Exception {
        inRequest(() -> {
            authenticator.forgetRememberMe(user);
            failure = new IllegalStateException();
            assertThrows(IllegalStateException.class, () -> authenticator.forgetRememberMe(user));
            assertEquals(Optional.empty(), text());
        });
    }

    @Test
    void logoutKeepsMessage() throws Exception {
        inRequest(() -> {
            authenticator.forgetRememberMe(user);
            authenticator.logout();
            assertEquals(Optional.of(FORGOTTEN), text());
        });
    }

    @Test
    void textIsEvaluatedOnEachCallOnly() throws Exception {
        var evaluations = new AtomicInteger();
        inRequest(() -> {
            ActionMessage.keepError(messages -> {
                evaluations.incrementAndGet();
                return messages.loginFailed();
            });
            assertEquals(0, evaluations.get());
            assertEquals(Optional.of("Login failed."), text());
            assertEquals(1, evaluations.get());
            assertEquals(Optional.of("Login failed."), text());
            assertEquals(2, evaluations.get());
            assertTrue(authenticator.getLastMessage().orElseThrow().isError());
        });
    }

    @Test
    void textsOfProviderStatusAreJoined() throws Exception {
        inRequest(() -> {
            ActionMessage.keep(SecurityProviderStatus.EMAIL_NOT_VERIFIED);
            var expected = settings.getMessage(SecurityMessages::providerNotLinked) + " " + settings.getMessage(SecurityMessages::emailNotVerified);
            assertEquals(Optional.of(expected), text());
        });
    }

    @Test
    void nothingIsKeptOutsideRequest() throws Exception {
        authenticator.forgetRememberMe(user);
        inRequest(() -> assertFalse(authenticator.getLastMessage().isPresent()));
    }

    private Optional<String> text() {
        return authenticator.getLastMessage().map(SecurityMessage::getText);
    }

    private void inRequest(Runnable actions) throws Exception {
        var context = Stubs.servletContext();
        settings = SecuritySettings.register(context, null);
        settings.resolve();
        var attributes = new HashMap<String, Object>();
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getServletContext" -> context;
            case "getDispatcherType" -> DispatcherType.REQUEST;
            case "getSession", "getRequestedSessionId" -> null;
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            case "removeAttribute" -> attributes.remove(args[0]);
            default -> throw new UnsupportedOperationException(method);
        });
        new CurrentExchange(true).doFilter(request, stub(HttpServletResponse.class), (filtered, response) -> actions.run());
    }

}
