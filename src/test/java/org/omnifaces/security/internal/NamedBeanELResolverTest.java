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
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;

import jakarta.el.ELContext;
import jakarta.el.ELResolver;
import jakarta.el.FunctionMapper;
import jakarta.el.VariableMapper;
import jakarta.enterprise.inject.spi.BeanManager;

import org.junit.jupiter.api.Test;

/**
 * The resolver leaves what is no named bean to the next resolver, and never writes.
 */
class NamedBeanELResolverTest {

    private final NamedBeanELResolver resolver = new NamedBeanELResolver(Stubs.stub(BeanManager.class, (method, args) -> switch (method) {
        case "getBeans" -> {
            assertEquals("unknown", args[0]);
            yield Set.of();
        }
        default -> throw new UnsupportedOperationException(method);
    }));

    private final ELContext context = new ELContext() {

        @Override
        public ELResolver getELResolver() {
            return resolver;
        }

        @Override
        public FunctionMapper getFunctionMapper() {
            return null;
        }

        @Override
        public VariableMapper getVariableMapper() {
            return null;
        }

    };

    @Test
    void unknownNameAndPropertyOfBeanAreLeftToNextResolver() {
        assertNull(resolver.getValue(context, null, "unknown"));
        assertNull(resolver.getValue(context, "bean", "property"));
        assertNull(resolver.getValue(context, null, 1));
        assertFalse(context.isPropertyResolved());
    }

    @Test
    void isReadOnly() {
        assertTrue(resolver.isReadOnly(context, null, "name"));
        assertNull(resolver.getType(context, null, "name"));
    }

}
