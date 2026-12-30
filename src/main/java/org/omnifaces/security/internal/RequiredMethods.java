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

import java.lang.reflect.Method;
import java.lang.reflect.Type;
import java.util.Arrays;
import java.util.Optional;
import java.util.stream.Collectors;

import jakarta.enterprise.inject.spi.Bean;
import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.enterprise.util.TypeLiteral;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityUserStore;

/**
 * Checks when the application starts that it implements the default methods which a setting needs, and which only throw by themselves.
 *
 * @param setting The attribute of {@link SecurityConfig} which needs the methods.
 * @param alternative What the developer can do instead of implementing a missing method.
 */
record RequiredMethods(String setting, String alternative) {

    static final Type USER_STORE = new TypeLiteral<SecurityUserStore<?>>() {

        private static final long serialVersionUID = 1L;

    }.getType();

    static final Type TOKEN_STORE = new TypeLiteral<SecurityTokenStore<?>>() {

        private static final long serialVersionUID = 1L;

    }.getType();

    static final Type MAILER = new TypeLiteral<SecurityMailer<?>>() {

        private static final long serialVersionUID = 1L;

    }.getType();

    private static final String MISSING_METHOD = "@SecurityConfig(%s) needs %s#%s(%s): please implement it in %s, or %s.";

    /**
     * Returns the bean of the application of the given type, if any.
     */
    static Optional<Bean<?>> findBean(BeanManager beanManager, Type type) {
        return Optional.ofNullable(beanManager.resolve(beanManager.getBeans(type)));
    }

    /**
     * Checks that the given type has its own implementation of the default method of the given contract with the given name, when it is a class of that
     * contract. The class of a bean which a producer creates is not known: a method which is missing there fails on its first call.
     *
     * @throws IllegalStateException When the method is missing.
     */
    void require(Class<?> contract, String name, Class<?> type) {
        if (contract.isAssignableFrom(type)) {
            Arrays.stream(contract.getMethods()).filter(method -> isNamed(method, name) && isInherited(method, type)).findAny().ifPresent(method -> {
                var parameters = Arrays.stream(method.getParameterTypes()).map(Class::getSimpleName).collect(Collectors.joining(", "));
                throw new IllegalStateException(
                    String.format(MISSING_METHOD, setting, contract.getSimpleName(), name, parameters, type.getName(), alternative)
                );
            });
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static boolean isNamed(Method method, String name) {
        return method.isDefault() && method.getName().equals(name);
    }

    /**
     * Returns whether the given type has no other implementation of the given default method. An overload has another number of parameters.
     */
    private static boolean isInherited(Method method, Class<?> type) {
        return Arrays.stream(type.getMethods())
            .filter(found -> found.getName().equals(method.getName()) && found.getParameterCount() == method.getParameterCount())
            .allMatch(method::equals);
    }

}
