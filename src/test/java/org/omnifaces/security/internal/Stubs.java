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

import java.lang.reflect.Proxy;
import java.util.HashMap;

import jakarta.servlet.ServletContext;

/**
 * Stubs of interfaces for unit tests, by a handler of method name and arguments. A stub equals only itself.
 */
final class Stubs {

    interface MethodHandler {

        Object handle(String method, Object[] args);

    }

    private Stubs() {
        throw new AssertionError();
    }

    /**
     * Returns a stub of the given interface which throws {@link UnsupportedOperationException} on every method.
     */
    static <T> T stub(Class<T> type) {
        return stub(type, (method, args) -> {
            throw new UnsupportedOperationException(method);
        });
    }

    /**
     * Returns a stub of the given interface whose methods the given handler handles.
     */
    static <T> T stub(Class<T> type, MethodHandler handler) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[] { type }, (proxy, method, args) -> switch (method.getName()) {
            case "equals" -> proxy == args[0];
            case "hashCode" -> System.identityHashCode(proxy);
            case "toString" -> type.getSimpleName();
            default -> handler.handle(method.getName(), args);
        }));
    }

    /**
     * Returns a servlet context which only keeps attributes.
     */
    static ServletContext servletContext() {
        var attributes = new HashMap<String, Object>();
        return stub(ServletContext.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
    }

    /**
     * Sets the given field of the given bean, or of the bean which it is an anonymous subclass of, as CDI does by {@code @Inject}.
     */
    static void inject(Object bean, String field, Object value) {
        try {
            var type = bean.getClass().isAnonymousClass() ? bean.getClass().getSuperclass() : bean.getClass();
            var injected = type.getDeclaredField(field);
            injected.setAccessible(true);
            injected.set(bean, value);
        }
        catch (ReflectiveOperationException e) {
            throw new IllegalArgumentException(field, e);
        }
    }

    /**
     * Throws the given checked exception without declaring it, as an interceptor of an application can. Throw it by a class: a stub wraps it.
     */
    @SuppressWarnings("unchecked")
    static <E extends Exception> void throwUndeclared(Exception exception) throws E {
        throw (E) exception;
    }

}
