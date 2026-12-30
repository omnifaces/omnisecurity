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

import java.lang.reflect.InvocationTargetException;
import java.util.ArrayList;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.internal.Expression.Part;

/**
 * Parses the attributes of {@link SecurityConfig} into an {@link Expression}, in one pass: a resolved value is never scanned for expressions again.
 */
final class ExpressionResolver {

    private static final Pattern EXPRESSION = Pattern.compile("\\$\\{(config|env|sys):([^}]*)}|#\\{([^}]+)}|\\$\\{([^}]*)}");
    private static final Pattern MALFORMED_EXPRESSION = Pattern.compile("[#$]\\{");
    private static final String MALFORMED = "An attribute of @SecurityConfig has an expression which starts with %s and has no closing brace or is empty. The value"
        + " is left out here, because it may be a secret.";
    private static final int SOURCE = 1;
    private static final int KEY = 2;
    private static final int EL = 3;
    private static final int IMMEDIATE_EL = 4;
    private static final int EMPTY_EXPRESSION_LENGTH = "${}".length();
    private static final String MICROPROFILE_CONFIG_PROVIDER = "org.eclipse.microprofile.config.ConfigProvider";
    private static final String MICROPROFILE_CONFIG = "org.eclipse.microprofile.config.Config";

    private ExpressionResolver() {
        throw new AssertionError();
    }

    /**
     * Returns the given value of the given expression as a string.
     *
     * @throws IllegalStateException When the given value is {@code null}.
     */
    static String require(Object value, String expression) {
        if (value == null) {
            throw new IllegalStateException("There is no value for " + expression);
        }

        return value.toString();
    }

    /**
     * Returns the given value as an expression, with its {@code ${...}} expressions resolved and its {@code #{...}} expressions kept for evaluation. A
     * {@code ${...}} expression other than {@code ${config:...}}, {@code ${env:...}} and {@code ${sys:...}} is EL, which the given evaluator evaluates.
     *
     * @param value The value.
     * @param el The evaluator of a {@code ${...}} expression, which it gets with its <code>${</code> and <code>}</code>.
     * @return The given value as an expression.
     * @throws IllegalStateException When a {@code ${...}} expression has no value, or when an expression has no closing brace or is empty.
     */
    static Expression parse(String value, Function<String, Object> el) {
        var parts = new ArrayList<Part>();
        var matcher = EXPRESSION.matcher(value);
        var end = 0;

        while (matcher.find()) {
            parts.add(toLiteral(value.substring(end, matcher.start())));
            parts.add(toPart(matcher, el));
            end = matcher.end();
        }

        parts.add(toLiteral(value.substring(end)));
        return new Expression(parts);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String getMicroProfileConfigValue(String key, String expression) {
        Object value;

        try {
            var classLoader = Thread.currentThread().getContextClassLoader();
            var config = Class.forName(MICROPROFILE_CONFIG_PROVIDER, true, classLoader).getMethod("getConfig").invoke(null);
            value = Class.forName(MICROPROFILE_CONFIG, true, classLoader).getMethod("getOptionalValue", String.class, Class.class)
                .invoke(config, key, String.class);
        }
        catch (InvocationTargetException e) {
            throw new IllegalStateException("Resolving " + expression + " failed.", e.getCause());
        }
        catch (ReflectiveOperationException | LinkageError e) {
            throw new IllegalStateException("Resolving " + expression + " needs MicroProfile Config, which this server does not provide.", e);
        }

        return ((Optional<?>) value).map(String.class::cast).orElse(null);
    }

    private static String resolveKey(String source, String key, String expression) {
        return require(key.isBlank() ? null : switch (source) {
            case "env" -> System.getenv(key);
            case "sys" -> System.getProperty(key);
            default -> getMicroProfileConfigValue(key, expression);
        }, expression);
    }

    private static String evaluateNow(String expression, Function<String, Object> el) {
        return require(expression.length() == EMPTY_EXPRESSION_LENGTH ? null : el.apply(expression), expression);
    }

    private static Part toLiteral(String text) {
        var malformed = MALFORMED_EXPRESSION.matcher(text);

        if (malformed.find()) {
            throw new IllegalStateException(String.format(MALFORMED, malformed.group()));
        }

        return new Part(text, false);
    }

    private static Part toPart(MatchResult match, Function<String, Object> el) {
        if (match.group(EL) != null) {
            return new Part(match.group(), true);
        }

        if (match.group(IMMEDIATE_EL) != null) {
            return new Part(evaluateNow(match.group(), el), false);
        }

        return new Part(resolveKey(match.group(SOURCE), match.group(KEY), match.group()), false);
    }

}
