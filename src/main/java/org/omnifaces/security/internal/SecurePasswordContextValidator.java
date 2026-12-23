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

import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Modifier;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import jakarta.validation.ConstraintDeclarationException;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import org.omnifaces.security.SecurePassword;
import org.omnifaces.security.internal.PasswordRules.Run;

/**
 * Validates {@link SecurePassword.Context} by {@link PasswordRules}: finds the {@link SecurePassword} properties of the validated class and its superclasses,
 * and the properties of {@link SecurePassword.Context#words()}, once per class, and reads each by its public getter, else by its field. A CDI client proxy
 * holds no state in its fields, so a CDI bean needs getters. A password is refused only when the words of the properties make it guessable, so that a password
 * which {@link SecurePasswordValidator} refuses, also by its length, gets no second message.
 */
public class SecurePasswordContextValidator implements ConstraintValidator<SecurePassword.Context, Object> {

    private static final String NO_WORDS = "@SecurePassword.Context(words) must name at least one property, and no blank one.";
    private static final String NO_PASSWORD = "@SecurePassword.Context needs a field or getter with @SecurePassword in %s.";
    private static final String NO_PROPERTY = "@SecurePassword.Context(words) names property %s, which %s has not.";
    private static final String UNREADABLE_PASSWORD = "@SecurePassword on %s of %s needs a public getter or a field of that name.";
    private static final String UNREADABLE = "Reading property %s of %s failed.";
    private static final String GETTER_PREFIX = "get";

    private final Map<Class<?>, BeanProperties> propertiesByClass = new ConcurrentHashMap<>();
    private SecurePassword.Context constraint;

    /**
     * Creates the validator. Jakarta Validation creates it.
     */
    public SecurePasswordContextValidator() {
    }

    /**
     * A property, read by its public getter, else by its field.
     */
    private record Property(String name, Method getter, Field field) {

        Object read(Object bean) {
            try {
                return getter != null ? getter.invoke(bean) : field.get(bean);
            }
            catch (IllegalAccessException | InvocationTargetException e) {
                throw new IllegalStateException(String.format(UNREADABLE, name, bean.getClass().getName()), e);
            }
        }

    }

    /**
     * A {@link SecurePassword} property, with its constraint, and the runs and the common words of that.
     */
    private record PasswordProperty(Property property, SecurePassword constraint, Set<Run> runs, List<String> commonWords) {

        PasswordProperty(Property property, SecurePassword constraint) {
            this(property, constraint, PasswordRules.runsOf(constraint), PasswordRules.commonWordsOf(constraint));
        }

    }

    /**
     * The {@link SecurePassword} properties and the properties of the words of a class.
     */
    private record BeanProperties(List<PasswordProperty> passwords, List<Property> words) {
    }

    @Override
    public void initialize(SecurePassword.Context constraint) {
        if (constraint.words().length == 0 || Arrays.stream(constraint.words()).anyMatch(String::isBlank)) {
            throw new ConstraintDeclarationException(NO_WORDS);
        }

        this.constraint = constraint;
    }

    @Override
    public boolean isValid(Object bean, ConstraintValidatorContext context) {
        if (bean == null) {
            return true;
        }

        var properties = propertiesByClass.computeIfAbsent(bean.getClass(), this::find);
        var words = new ArrayList<String>();

        for (var property : properties.words()) {
            var value = property.read(bean);

            if (value != null) {
                words.addAll(PasswordRules.wordsOf(value.toString()));
            }
        }

        var valid = true;

        for (var password : properties.passwords()) {
            var value = password.property().read(bean);

            if (value != null && isGuessableBy(value.toString(), password, words)) {
                context.disableDefaultConstraintViolation();
                context.buildConstraintViolationWithTemplate(constraint.message()).addPropertyNode(password.property().name()).addConstraintViolation();
                valid = false;
            }
        }

        return valid;
    }

    private BeanProperties find(Class<?> type) {
        var passwords = new ArrayList<PasswordProperty>();

        for (var entry : findPasswordConstraints(type).entrySet()) {
            var name = entry.getKey();
            var property = findProperty(type, name)
                .orElseThrow(() -> new ConstraintDeclarationException(String.format(UNREADABLE_PASSWORD, name, type.getName())));
            passwords.add(new PasswordProperty(property, entry.getValue()));
        }

        if (passwords.isEmpty()) {
            throw new ConstraintDeclarationException(String.format(NO_PASSWORD, type.getName()));
        }

        var words = new ArrayList<Property>();

        for (var name : constraint.words()) {
            words.add(findProperty(type, name).orElseThrow(() -> new ConstraintDeclarationException(String.format(NO_PROPERTY, name, type.getName()))));
        }

        return new BeanProperties(passwords, words);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether the given words make the given password guessable. The time to look for them grows steeply with the length of the password, which bean
     * validation passes also when its {@link SecurePassword} refuses it: a password of a refused length is therefore not looked at.
     */
    private static boolean isGuessableBy(String value, PasswordProperty property, List<String> words) {
        if (PasswordRules.isTooLong(value)) {
            return false;
        }

        var password = PasswordRules.normalize(value);

        if (!PasswordRules.isAllowedLength(password, property.constraint())) {
            return false;
        }

        var otherWords = new ArrayList<>(property.commonWords());
        otherWords.addAll(SecurePasswordValidator.contextWords());

        if (PasswordRules.isMadeOf(password, property.runs(), otherWords)) {
            return false;
        }

        otherWords.addAll(words);
        return PasswordRules.isMadeOf(password, property.runs(), otherWords);
    }

    private static Map<String, SecurePassword> findPasswordConstraints(Class<?> type) {
        var constraints = new LinkedHashMap<String, SecurePassword>();

        for (var current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            for (var field : current.getDeclaredFields()) {
                if (field.isAnnotationPresent(SecurePassword.class) && !Modifier.isStatic(field.getModifiers())) {
                    constraints.putIfAbsent(field.getName(), field.getAnnotation(SecurePassword.class));
                }
            }

            for (var method : current.getDeclaredMethods()) {
                if (method.isAnnotationPresent(SecurePassword.class) && method.getParameterCount() == 0 && !Modifier.isStatic(method.getModifiers())) {
                    constraints.putIfAbsent(propertyName(method.getName()), method.getAnnotation(SecurePassword.class));
                }
            }
        }

        return constraints;
    }

    private static Optional<Property> findProperty(Class<?> type, String name) {
        var getter = findGetter(type, name);

        if (getter != null) {
            return Optional.of(new Property(name, getter, null));
        }

        for (var current = type; current != null && current != Object.class; current = current.getSuperclass()) {
            for (var field : current.getDeclaredFields()) {
                if (field.getName().equals(name) && !Modifier.isStatic(field.getModifiers()) && field.trySetAccessible()) {
                    return Optional.of(new Property(name, null, field));
                }
            }
        }

        return Optional.empty();
    }

    private static Method findGetter(Class<?> type, String name) {
        for (var candidate : List.of(GETTER_PREFIX + Character.toUpperCase(name.charAt(0)) + name.substring(1), name)) {
            var method = findPublicMethod(type, candidate);

            if (
                method != null && method.getReturnType() != void.class && method.getDeclaringClass() != Object.class
                    && !Modifier.isStatic(method.getModifiers())
                    && isCallable(method)
            ) {
                return method;
            }
        }

        return null;
    }

    private static boolean isCallable(Method method) {
        return Modifier.isPublic(method.getDeclaringClass().getModifiers()) || method.trySetAccessible();
    }

    private static Method findPublicMethod(Class<?> type, String name) {
        try {
            return type.getMethod(name);
        }
        catch (NoSuchMethodException e) {
            return null;
        }
    }

    private static String propertyName(String methodName) {
        if (methodName.length() <= GETTER_PREFIX.length() || !methodName.startsWith(GETTER_PREFIX)) {
            return methodName;
        }

        var name = methodName.substring(GETTER_PREFIX.length());

        if (name.length() > 1 && Character.isUpperCase(name.charAt(1))) {
            return name;
        }

        return name.substring(0, 1).toLowerCase(Locale.ROOT) + name.substring(1);
    }

}
