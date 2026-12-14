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

import java.util.function.Function;

import jakarta.faces.context.FacesContext;

/**
 * Evaluates EL expressions by Faces. Only load this class when {@link Expression#FACES_AVAILABLE}: it needs the Faces classes.
 */
final class FacesEvaluator {

    private FacesEvaluator() {
        throw new AssertionError();
    }

    /**
     * Returns the evaluator of EL expressions by the Faces request of the current thread.
     *
     * @return The evaluator of EL expressions by Faces, or {@code null} outside a Faces request.
     */
    static Function<String, Object> current() {
        var context = FacesContext.getCurrentInstance();
        return context == null ? null : expression -> context.getApplication().evaluateExpressionGet(context, expression, Object.class);
    }

}
