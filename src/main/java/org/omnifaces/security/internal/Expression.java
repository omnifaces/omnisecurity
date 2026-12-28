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

import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;

import jakarta.el.ELProcessor;
import jakarta.enterprise.inject.spi.CDI;

/**
 * An attribute of {@code SecurityConfig} whose {@code ${...}} expressions are resolved, and whose {@code #{...}} expressions are evaluated on every use.
 */
public final class Expression {

    /**
     * A part of an expression: fixed text, or an EL expression with its <code>#{</code> and <code>}</code>.
     */
    record Part(String text, boolean el) {
    }

    /**
     * Whether the server provides Faces to this application. Only then may {@link FacesEvaluator} be loaded, and may {@link Redirects} use Faces types.
     */
    public static final boolean FACES_AVAILABLE = isFacesAvailable();

    private static final String FACES_CONTEXT = "jakarta.faces.context.FacesContext";
    private static final String EL_START = "#{";
    private static final String EL_END = "}";

    private final List<Part> parts;
    private final String text;

    Expression(List<Part> parts) {
        this.parts = List.copyOf(parts);
        text = parts.stream().anyMatch(Part::el) ? null : parts.stream().map(Part::text).collect(Collectors.joining());
    }

    /**
     * Returns whether this expression has an EL part, which is evaluated on every use.
     *
     * @return Whether this expression has an EL part.
     */
    boolean hasEL() {
        return text == null;
    }

    /**
     * Returns this expression with its EL parts evaluated by the given evaluator.
     *
     * @param el The evaluator of an EL expression, which it gets with its <code>#{</code> and <code>}</code>.
     * @return This expression with its EL parts evaluated.
     * @throws IllegalStateException When an EL part has no value.
     */
    String evaluate(Function<String, Object> el) {
        if (text != null) {
            return text;
        }

        var builder = new StringBuilder();

        for (var part : parts) {
            if (part.el()) {
                builder.append(ExpressionResolver.require(el.apply(part.text()), part.text()));
            }
            else {
                builder.append(part.text());
            }
        }

        return builder.toString();
    }

    /**
     * Returns this expression with its EL parts evaluated: by Faces within a Faces request, so they can reach its resource bundles and follow the locale of the
     * view; else by the named CDI beans of the application, which are destroyed afterwards, so a {@code @Dependent} bean does not outlive the evaluation.
     *
     * @return This expression with its EL parts evaluated.
     * @throws IllegalStateException When an EL part has no value.
     */
    String evaluate() {
        if (text != null) {
            return text;
        }

        var faces = FACES_AVAILABLE ? FacesEvaluator.current() : null;
        return faces == null ? evaluateByCDI(this::evaluate) : evaluate(faces);
    }

    /**
     * Returns the outcome of the given action, which gets an evaluator of EL expressions by the named CDI beans of the application. The beans which the
     * evaluator created are destroyed afterwards, so a {@code @Dependent} bean does not outlive the action.
     *
     * @param <R> The type of the outcome.
     * @param action The action, which gets the evaluator of an EL expression with its <code>#{</code> or <code>${</code> and <code>}</code>.
     * @return The outcome of the given action.
     */
    static <R> R evaluateByCDI(Function<Function<String, Object>, R> action) {
        try (var evaluator = new CDIEvaluator()) {
            return action.apply(evaluator);
        }
    }

    /**
     * Evaluates EL expressions by the named CDI beans of the application. It looks up CDI on first use only, and destroys the beans it created when closed.
     */
    private static final class CDIEvaluator implements Function<String, Object>, AutoCloseable {

        private NamedBeanELResolver beans;
        private ELProcessor processor;

        @Override
        public Object apply(String expression) {
            if (processor == null) {
                beans = new NamedBeanELResolver(CDI.current().getBeanManager());
                processor = new ELProcessor();
                processor.getELManager().addELResolver(beans);
            }

            return processor.eval(expression.substring(EL_START.length(), expression.length() - EL_END.length()));
        }

        @Override
        public void close() {
            if (beans != null) {
                beans.release();
            }
        }

    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static boolean isFacesAvailable() {
        try {
            Class.forName(FACES_CONTEXT, false, Expression.class.getClassLoader());
            return true;
        }
        catch (ClassNotFoundException | LinkageError e) {
            return false;
        }
    }

}
