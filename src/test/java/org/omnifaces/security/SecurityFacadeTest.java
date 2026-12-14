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
package org.omnifaces.security;

import static org.junit.jupiter.api.Assertions.assertFalse;

import java.lang.reflect.Executable;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;

/**
 * CDI reads every field and method signature of a bean class, so the {@code security} bean has no Faces types in them: else an application without Faces fails
 * to deploy.
 */
class SecurityFacadeTest {

    private static final String FACES_PACKAGE = "jakarta.faces.";

    @Test
    void signaturesHaveNoFacesTypes() {
        var types = new ArrayList<Class<?>>();
        Arrays.stream(SecurityFacade.class.getDeclaredFields()).forEach(field -> types.add(field.getType()));
        List<Executable> executables = new ArrayList<>(List.of(SecurityFacade.class.getDeclaredMethods()));
        executables.addAll(List.of(SecurityFacade.class.getDeclaredConstructors()));

        for (var executable : executables) {
            types.addAll(List.of(executable.getParameterTypes()));
            types.addAll(List.of(executable.getExceptionTypes()));

            if (executable instanceof Method method) {
                types.add(method.getReturnType());
            }
        }

        types.forEach(type -> assertFalse(type.getName().startsWith(FACES_PACKAGE), type.getName()));
    }

}
