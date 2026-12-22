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

import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

/**
 * A missing or empty password gets no hash: it would become the password of the user.
 */
class SecurityPasswordsTest {

    @Test
    void missingOrEmptyPasswordIsRefused() {
        assertThrows(IllegalArgumentException.class, () -> new SecurityPasswords().hash(null));
        assertThrows(IllegalArgumentException.class, () -> new SecurityPasswords().hash(""));
    }

}
