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

import java.lang.reflect.Modifier;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.lang.reflect.TypeVariable;
import java.util.Arrays;
import java.util.Set;

import jakarta.enterprise.inject.spi.BeanManager;
import jakarta.enterprise.util.TypeLiteral;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * Counts the wrong passwords and MFA codes of a user in the {@link SecurityUserStore}, when {@link SecurityConfig#maxLoginFailures()} is on.
 */
final class LoginFailures {

    private static final String MISSING_METHOD = "@SecurityConfig(maxLoginFailures) needs %s#%s: please implement it in %s, or set maxLoginFailures to 0.";

    private LoginFailures() {
        throw new AssertionError();
    }

    /**
     * Checks that the {@link SecurityUserStore} bean of the application and its user have the methods which count the failures, see
     * {@link #requireMethods(Class, Set)}.
     *
     * @throws IllegalStateException When one is missing.
     */
    static void require(BeanManager beanManager) {
        var bean = beanManager.resolve(beanManager.getBeans(new TypeLiteral<SecurityUserStore<?>>() {

            private static final long serialVersionUID = 1L;

        }.getType()));

        if (bean != null) {
            requireMethods(bean.getBeanClass(), bean.getTypes());
        }
    }

    /**
     * Checks that the given class of a store and its user have the methods which count the failures. The class of a store which a producer creates is not
     * known, and neither is that of the users when the store names only an interface or abstract class: a method which is missing there fails on its first
     * call.
     *
     * @param beanClass The class of the store, or the one of its producer.
     * @param types The types of the store.
     * @throws IllegalStateException When a method is missing.
     */
    static void requireMethods(Class<?> beanClass, Set<Type> types) {
        requireMethod(SecurityUserStore.class, "addLoginFailure", beanClass);
        requireMethod(SecurityUserStore.class, "resetLoginFailures", beanClass);

        for (var type : types) {
            if (
                type instanceof ParameterizedType store && store.getRawType() == SecurityUserStore.class
                    && classOf(store.getActualTypeArguments()[0]) instanceof Class<?> user && !Modifier.isAbstract(user.getModifiers())
            ) {
                requireMethod(SecurityUser.class, "getLoginFailures", user);
            }
        }
    }

    /**
     * Returns the class of the given type argument: of a type variable its first bound, and of a generic class its raw type.
     */
    private static Type classOf(Type type) {
        var bound = type instanceof TypeVariable<?> variable ? variable.getBounds()[0] : type;
        return bound instanceof ParameterizedType generic ? generic.getRawType() : bound;
    }

    /**
     * Checks that the given type has its own implementation of the given default method of the given contract, when it is a class of that contract.
     */
    static void requireMethod(Class<?> contract, String name, Class<?> type) {
        if (
            contract.isAssignableFrom(type)
                && Arrays.stream(type.getMethods()).noneMatch(method -> method.getName().equals(name) && method.getDeclaringClass() != contract)
        ) {
            throw new IllegalStateException(String.format(MISSING_METHOD, contract.getSimpleName(), name, type.getName()));
        }
    }

    /**
     * Counts a wrong password of the given user, or sets the count back to zero after a right one. The right password of a user with MFA leaves the count as
     * is, else whoever knows the password could try codes without end. Nothing counts for a user without a password.
     */
    static void countPassword(SecurityUserStore<SecurityUser> userStore, SecuritySettings settings, SecurityUser user, boolean right) {
        if (user.getPasswordHash() != null && (!right || user.getTotpSecret() == null)) {
            count(userStore, settings, user, right);
        }
    }

    /**
     * Counts a wrong password or code of the given user, or sets the count back to zero after a right one. A password which is blocked already stays so.
     */
    static void count(SecurityUserStore<SecurityUser> userStore, SecuritySettings settings, SecurityUser user, boolean right) {
        if (settings.getMaxLoginFailures() == 0) {
            return;
        }

        if (!right) {
            userStore.addLoginFailure(user);
        }
        else if (user.getLoginFailures() > 0 && !isBlocked(settings, user)) {
            userStore.resetLoginFailures(user);
        }
    }

    /**
     * Returns whether the password of the given user is blocked, because the user has at least {@link SecurityConfig#maxLoginFailures()} failures.
     */
    static boolean isBlocked(SecuritySettings settings, SecurityUser user) {
        var maxLoginFailures = settings.getMaxLoginFailures();
        return maxLoginFailures > 0 && user.getLoginFailures() >= maxLoginFailures;
    }

    /**
     * Returns whether the password of the given user, as stored now, is blocked. The count may grow while a password is hashed.
     */
    static boolean isBlockedNow(SecurityUserStore<SecurityUser> userStore, SecuritySettings settings, SecurityUser user) {
        return settings.getMaxLoginFailures() > 0
            && userStore.findByCallerUniqueId(user.getCallerUniqueId()).filter(stored -> isBlocked(settings, stored)).isPresent();
    }

    /**
     * Unblocks the password of the given user, who got a new one by a link.
     */
    static void reset(SecurityUserStore<SecurityUser> userStore, SecuritySettings settings, SecurityUser user) {
        if (settings.getMaxLoginFailures() > 0) {
            userStore.resetLoginFailures(user);
        }
    }

}
