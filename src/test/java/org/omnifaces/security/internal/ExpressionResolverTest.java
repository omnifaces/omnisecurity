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

import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class ExpressionResolverTest {

    private static final Function<String, Object> NO_EL = el -> {
        throw new AssertionError(el);
    };

    private static final String PROPERTY = "omnisecurity.test.page";

    @AfterEach
    void clearProperty() {
        System.clearProperty(PROPERTY);
    }

    @Test
    void literalValueIsKept() {
        assertEquals("/login.xhtml", resolve("/login.xhtml"));
    }

    @Test
    void systemPropertyIsResolved() {
        System.setProperty(PROPERTY, "/signin");
        assertEquals("/signin.xhtml", resolve("${sys:" + PROPERTY + "}.xhtml"));
    }

    @Test
    void environmentVariableIsResolved() {
        assertEquals(System.getenv("PATH"), resolve("${env:PATH}"));
    }

    @Test
    void resolvedValueIsNotResolvedAgain() {
        System.setProperty(PROPERTY, "/a#{b}${sys:c}");
        assertEquals("/a#{b}${sys:c}", resolve("${sys:" + PROPERTY + "}"));
    }

    @Test
    void microProfileConfigValueIsResolved() {
        System.setProperty(PROPERTY, "/signin");
        assertEquals("/signin.xhtml", resolve("${config:" + PROPERTY + "}.xhtml"));
    }

    @Test
    void microProfileConfigWhichFailsIsReportedWithExpression() {
        System.setProperty(PROPERTY, "${" + PROPERTY + "}");
        var exception = assertThrows(IllegalStateException.class, () -> resolve("${config:" + PROPERTY + "}"));
        assertEquals("Resolving ${config:" + PROPERTY + "} failed.", exception.getMessage());
    }

    @Test
    void missingMicroProfileConfigIsReportedWithExpression() {
        var thread = Thread.currentThread();
        var classLoader = thread.getContextClassLoader();
        thread.setContextClassLoader(ClassLoader.getPlatformClassLoader());

        try {
            var exception = assertThrows(IllegalStateException.class, () -> resolve("${config:" + PROPERTY + "}"));
            assertTrue(exception.getMessage().startsWith("Resolving ${config:" + PROPERTY + "} needs MicroProfile Config"), exception.getMessage());
        }
        finally {
            thread.setContextClassLoader(classLoader);
        }
    }

    @Test
    void emptyKeyFails() {
        var exception = assertThrows(IllegalStateException.class, () -> resolve("${config:}"));
        assertTrue(exception.getMessage().startsWith("There is no value for"), exception.getMessage());
    }

    @Test
    void missingValueFails() {
        assertThrows(IllegalStateException.class, () -> resolve("${sys:" + PROPERTY + "}"));
    }

    @Test
    void emptyExpressionFails() {
        assertThrows(IllegalStateException.class, () -> resolve("${}"));
    }

    @Test
    void malformedExpressionFails() {
        for (var expression : List.of("#{foo", "${foo", "#{}", "#{foo\n")) {
            var exception = assertThrows(IllegalStateException.class, () -> resolve("/user/" + expression), expression);
            assertTrue(exception.getMessage().contains(expression.substring(0, 2)), exception.getMessage());
            assertFalse(exception.getMessage().contains("foo"), exception.getMessage());
            assertThrows(IllegalStateException.class, () -> resolve("${sys:java.version}" + expression), expression);
        }
    }

    @Test
    void immediateELIsEvaluatedOnceWhileParsing() {
        var evaluations = new ArrayList<String>();
        var expression = ExpressionResolver.parse("/${pages.login}.xhtml", el -> evaluations.add(el) ? "signin" : null);
        assertEquals("/signin.xhtml", expression.evaluate(NO_EL));
        assertEquals("/signin.xhtml", expression.evaluate(NO_EL));
        assertEquals(List.of("${pages.login}"), evaluations);
    }

    @Test
    void immediateELWithoutValueFails() {
        assertThrows(IllegalStateException.class, () -> ExpressionResolver.parse("${pages.login}", el -> null));
    }

    @Test
    void elIsEvaluatedOnEveryUse() {
        var evaluations = new ArrayList<String>();
        var expression = ExpressionResolver.parse("/#{pages.login}.xhtml", NO_EL);
        assertEquals("/signin.xhtml", expression.evaluate(el -> evaluations.add(el) ? "signin" : null));
        assertEquals("/signin.xhtml", expression.evaluate(el -> evaluations.add(el) ? "signin" : null));
        assertEquals(List.of("#{pages.login}", "#{pages.login}"), evaluations);
    }

    @Test
    void elWithoutValueFails() {
        var expression = ExpressionResolver.parse("#{pages.login}", NO_EL);
        assertThrows(IllegalStateException.class, () -> expression.evaluate(el -> null));
    }

    private static String resolve(String value) {
        return ExpressionResolver.parse(value, NO_EL).evaluate(NO_EL);
    }

}
