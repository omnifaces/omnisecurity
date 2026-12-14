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
package org.omnifaces.security.test.dependentstores;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * Tests that a {@code @Dependent} user store and token store are each created once, and not on every use, so that they do not pile up until the application
 * stops.
 */
public class DependentStoresIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchive(DependentStoresIT.class);
    }

    @Test
    void dependentStoresAreCreatedOnce() {
        post("create", Map.of());
        post("create", Map.of());
        assertEquals("1:1", post("create", Map.of()).body());
    }

}
