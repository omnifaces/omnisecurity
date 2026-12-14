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

import jakarta.enterprise.event.Observes;
import jakarta.enterprise.inject.spi.Extension;
import jakarta.enterprise.inject.spi.ProcessAnnotatedType;
import jakarta.enterprise.inject.spi.ProcessBeanAttributes;
import jakarta.enterprise.inject.spi.WithAnnotations;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityFacade;

/**
 * Gives the {@link SecurityFacade} bean the {@link SecurityConfig#beanName()} of the application, and removes it when the server provides no Faces to the
 * application.
 */
public class BeanNamer implements Extension {

    private static final String EL_NOT_SUPPORTED = "@SecurityConfig(beanName) is resolved when CDI starts, so it cannot hold EL: ";

    private String beanName;

    /**
     * Returns the given bean name with its expressions resolved.
     *
     * @throws IllegalStateException When the given bean name holds EL, or an expression has no value.
     */
    static String resolve(String beanName) {
        Function<String, Object> noEL = expression -> {
            throw new IllegalStateException(EL_NOT_SUPPORTED + beanName);
        };

        return ExpressionResolver.parse(beanName, noEL).evaluate(noEL);
    }

    <T> void findConfig(@Observes @WithAnnotations(SecurityConfig.class) ProcessAnnotatedType<T> event) {
        var type = event.getAnnotatedType();

        if (type.getJavaClass() == SecuritySettings.Defaults.class) {
            event.veto();
        }
        else if (type.isAnnotationPresent(SecurityConfig.class)) {
            beanName = resolve(type.getAnnotation(SecurityConfig.class).beanName());
        }
    }

    void vetoFacadeWithoutFaces(@Observes ProcessAnnotatedType<SecurityFacade> event) {
        if (!Expression.FACES_AVAILABLE) {
            event.veto();
        }
    }

    void nameFacade(@Observes ProcessBeanAttributes<SecurityFacade> event) {
        if (beanName != null) {
            event.configureBeanAttributes().name(beanName);
        }
    }

}
