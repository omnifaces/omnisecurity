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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.SessionTrackingMode;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.Test;

class CurrentExchangeTest {

    private final CurrentExchange before = new CurrentExchange(false);
    private final CurrentExchange after = new CurrentExchange(true);

    @Test
    void sessionIdInURLIsRefused() {
        assertDoesNotThrow(() -> before.init(configWith(SessionTrackingMode.COOKIE)));
        var exception = assertThrows(IllegalStateException.class, () -> before.init(configWith(SessionTrackingMode.COOKIE, SessionTrackingMode.URL)));
        assertEquals(CurrentExchange.URL_TRACKING, exception.getMessage());
    }

    @Test
    void exchangeIsCurrentWithinFilterChain() throws Exception {
        var request = request(DispatcherType.REQUEST);
        var response = stub(HttpServletResponse.class);
        after.doFilter(request, response, chain(() -> {
            assertSame(request, CurrentExchange.request());
            assertSame(response, CurrentExchange.response());
        }));
    }

    @Test
    void requestWhichStartedBeforeLoginByAnotherRequestDoesNotOwnSession() throws Exception {
        var sessionAttributes = new HashMap<String, Object>();
        var held = requestIn(sessionAttributes);
        var login = requestIn(sessionAttributes);
        before.doFilter(held, stub(HttpServletResponse.class), chain(() -> {
            assertTrue(Sessions.isOwn(held));
            Sessions.changeIdIfAny(login);
            assertFalse(Sessions.isOwn(held));
        }));
    }

    @Test
    void afterInstanceRestoresBeforeExchangeForDeclaredFilter() throws Exception {
        var outer = request(DispatcherType.REQUEST);
        var wrapped = request(DispatcherType.REQUEST);
        var response = stub(HttpServletResponse.class);
        before.doFilter(outer, response, chain(() -> {
            after.doFilter(wrapped, response, chain(() -> assertSame(wrapped, CurrentExchange.request())));
            assertSame(outer, CurrentExchange.request());
        }));
    }

    @Test
    void forwardByDeclaredFilterGetsOwnExchange() throws Exception {
        var forwarded = request(DispatcherType.FORWARD);
        var forwardedResponse = stub(HttpServletResponse.class);
        before.doFilter(request(DispatcherType.REQUEST), stub(HttpServletResponse.class), chain(() -> {
            before.doFilter(forwarded, forwardedResponse, chain(() -> after.doFilter(forwarded, forwardedResponse, chain(() -> {
                assertSame(forwarded, CurrentExchange.request());
                assertSame(forwardedResponse, CurrentExchange.response());
            }))));
        }));
    }

    @Test
    void forwardByServletKeepsFilteredExchange() throws Exception {
        var wrapped = request(DispatcherType.REQUEST);
        var wrappedResponse = stub(HttpServletResponse.class);
        var forwarded = request(DispatcherType.FORWARD);
        before.doFilter(request(DispatcherType.REQUEST), stub(HttpServletResponse.class), chain(() -> {
            after.doFilter(wrapped, wrappedResponse, chain(() -> {
                before
                    .doFilter(forwarded, stub(HttpServletResponse.class), chain(() -> after.doFilter(forwarded, stub(HttpServletResponse.class), chain(() -> {
                        assertSame(wrapped, CurrentExchange.request());
                        assertSame(wrappedResponse, CurrentExchange.response());
                    }))));
            }));
        }));
    }

    @Test
    void forwardKeepsOuterExchange() throws Exception {
        var outer = request(DispatcherType.REQUEST);
        var response = stub(HttpServletResponse.class);
        after.doFilter(outer, response, chain(() -> {
            after.doFilter(request(DispatcherType.FORWARD), stub(HttpServletResponse.class), chain(() -> {
                assertSame(outer, CurrentExchange.request());
                assertSame(response, CurrentExchange.response());
            }));
            assertSame(outer, CurrentExchange.request());
        }));
    }

    @Test
    void includeKeepsOuterExchange() throws Exception {
        var outer = request(DispatcherType.REQUEST);
        var response = stub(HttpServletResponse.class);
        after.doFilter(outer, response, chain(() -> {
            after.doFilter(request(DispatcherType.INCLUDE), stub(HttpServletResponse.class), chain(() -> {
                assertSame(outer, CurrentExchange.request());
                assertSame(response, CurrentExchange.response());
            }));
        }));
    }

    @Test
    void exceptionInNestedChainRestoresOuterExchange() throws Exception {
        var outer = request(DispatcherType.REQUEST);
        var response = stub(HttpServletResponse.class);
        after.doFilter(outer, response, chain(() -> {
            assertThrows(IllegalArgumentException.class, () -> after.doFilter(request(DispatcherType.ERROR), response, chain(() -> {
                throw new IllegalArgumentException();
            })));
            assertSame(outer, CurrentExchange.request());
        }));
    }

    @Test
    void forwardWithoutOuterExchangeIsCurrent() throws Exception {
        var forwarded = request(DispatcherType.FORWARD);
        after.doFilter(forwarded, stub(HttpServletResponse.class), chain(() -> assertSame(forwarded, CurrentExchange.request())));
        assertThrows(IllegalStateException.class, CurrentExchange::request);
    }

    @Test
    void noExchangeAfterFilterChain() throws Exception {
        after.doFilter(request(DispatcherType.REQUEST), stub(HttpServletResponse.class), chain(() -> {
        }));
        var exception = assertThrows(IllegalStateException.class, CurrentExchange::request);
        assertEquals(CurrentExchange.NO_REQUEST, exception.getMessage());
    }

    @Test
    void noExchangeOutsideFilterChain() {
        assertThrows(IllegalStateException.class, CurrentExchange::response);
    }

    private interface Body {

        void run() throws Exception;

    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static FilterChain chain(Body body) {
        return (request, response) -> {
            try {
                body.run();
            }
            catch (RuntimeException | Error e) {
                throw e;
            }
            catch (Exception e) {
                throw new IllegalStateException(e);
            }
        };
    }

    private static HttpServletRequest request(DispatcherType dispatcherType) {
        return stub(HttpServletRequest.class, dispatcherType);
    }

    private static FilterConfig configWith(SessionTrackingMode... modes) {
        var context = Stubs.stub(ServletContext.class, (method, args) -> switch (method) {
            case "getEffectiveSessionTrackingModes" -> Set.of(modes);
            default -> throw new UnsupportedOperationException(method);
        });
        return Stubs.stub(FilterConfig.class, (method, args) -> context);
    }

    private static HttpServletRequest requestIn(Map<String, Object> sessionAttributes) {
        var request = request(DispatcherType.REQUEST);
        var session = Stubs.stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> sessionAttributes.get(args[0]);
            case "setAttribute" -> sessionAttributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        return Stubs.stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getSession" -> session;
            case "changeSessionId" -> "new";
            case "getRequestedSessionId", "getHeader" -> null;
            case "getDispatcherType" -> request.getDispatcherType();
            case "getMethod" -> request.getMethod();
            case "getQueryString" -> request.getQueryString();
            case "getAttribute" -> request.getAttribute((String) args[0]);
            case "setAttribute" -> {
                request.setAttribute((String) args[0], args[1]);
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
    }

    private static <T> T stub(Class<T> type) {
        return stub(type, null);
    }

    private static <T> T stub(Class<T> type, DispatcherType dispatcherType) {
        var attributes = new HashMap<String, Object>();
        return Stubs.stub(type, (method, args) -> switch (method) {
            case "getDispatcherType" -> dispatcherType;
            case "getMethod" -> "OPTIONS";
            case "getQueryString", "getSession", "getRequestedSessionId", "getHeader" -> null;
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
    }

}
