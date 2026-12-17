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

import static org.omnifaces.security.internal.Stubs.stub;

import java.util.ArrayList;
import java.util.List;

import jakarta.validation.ConstraintValidatorContext;
import jakarta.validation.ConstraintValidatorContext.ConstraintViolationBuilder;
import jakarta.validation.ConstraintValidatorContext.ConstraintViolationBuilder.NodeBuilderCustomizableContext;

/**
 * A {@link ConstraintValidatorContext} for unit tests which records the custom violations, each as its template, followed by {@code @} and the property node
 * when there is one. The default violation must be disabled before a custom one is added.
 */
final class Violations {

    private final List<String> recorded = new ArrayList<>();
    private boolean defaultDisabled;

    final ConstraintValidatorContext context = stub(ConstraintValidatorContext.class, (method, args) -> switch (method) {
        case "disableDefaultConstraintViolation" -> {
            defaultDisabled = true;
            yield null;
        }
        case "buildConstraintViolationWithTemplate" -> builder((String) args[0]);
        default -> throw new UnsupportedOperationException(method);
    });

    private ConstraintViolationBuilder builder(String template) {
        return stub(ConstraintViolationBuilder.class, (method, args) -> switch (method) {
            case "addConstraintViolation" -> record(template);
            case "addPropertyNode" -> stub(NodeBuilderCustomizableContext.class, (nodeMethod, nodeArgs) -> switch (nodeMethod) {
                case "addConstraintViolation" -> record(template + "@" + args[0]);
                default -> throw new UnsupportedOperationException(nodeMethod);
            });
            default -> throw new UnsupportedOperationException(method);
        });
    }

    private ConstraintValidatorContext record(String violation) {
        if (!defaultDisabled) {
            throw new IllegalStateException("Default violation not disabled before " + violation);
        }

        recorded.add(violation);
        return context;
    }

    List<String> recorded() {
        return recorded;
    }

}
