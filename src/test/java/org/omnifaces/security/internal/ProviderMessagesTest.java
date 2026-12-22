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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.Arrays;
import java.util.stream.Collectors;

import jakarta.faces.webapp.FacesServlet;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletRegistration;

import org.junit.jupiter.api.Test;

/**
 * Only an application with a {@link FacesServlet} shows the outcome of a login by a provider as Faces message.
 */
class ProviderMessagesTest {

    @Test
    void findsFacesServlet() {
        assertTrue(ProviderMessages.hasFacesServlet(contextOf("com.example.Missing", FacesServlet.class.getName())));
    }

    @Test
    void findsNoneInApplicationWithoutFaces() {
        assertFalse(ProviderMessages.hasFacesServlet(contextOf()));
        assertFalse(ProviderMessages.hasFacesServlet(contextOf(null, "com.example.Missing", String.class.getName())));
    }

    private static ServletContext contextOf(String... servletClassNames) {
        var registrations = Arrays.stream(servletClassNames)
            .map(className -> stub(ServletRegistration.class, (method, args) -> className))
            .collect(Collectors.toMap(System::identityHashCode, registration -> registration));
        return stub(ServletContext.class, (method, args) -> registrations);
    }

}
