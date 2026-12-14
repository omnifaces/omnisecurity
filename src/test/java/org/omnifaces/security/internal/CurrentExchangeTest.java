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

import java.lang.reflect.Proxy;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.Test;

class CurrentExchangeTest {

    private final CurrentExchange before = new CurrentExchange(false);
    private final CurrentExchange after = new CurrentExchange(true);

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

    private static <T> T stub(Class<T> type) {
        return stub(type, null);
    }

    private static <T> T stub(Class<T> type, DispatcherType dispatcherType) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, (proxy, method, args) -> {
            if (method.getName().equals("getDispatcherType")) {
                return dispatcherType;
            }

            if (method.getName().equals("getMethod")) {
                return "POST";
            }

            if (method.getName().equals("getQueryString")) {
                return null;
            }

            if (method.getName().equals("hashCode")) {
                return System.identityHashCode(proxy);
            }

            if (method.getName().equals("equals")) {
                return proxy == args[0];
            }

            if (method.getName().equals("toString")) {
                return type.getSimpleName();
            }

            throw new UnsupportedOperationException(method.getName());
        }));
    }

}
