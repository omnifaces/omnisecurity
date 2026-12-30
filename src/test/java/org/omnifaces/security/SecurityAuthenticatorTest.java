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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import jakarta.security.enterprise.AuthenticationStatus;

import org.junit.jupiter.api.Test;

class SecurityAuthenticatorTest {

    @Test
    void loginWithoutEmailOrPasswordFails() {
        var authenticator = new SecurityAuthenticator();
        assertEquals(AuthenticationStatus.SEND_FAILURE, authenticator.login(null, "password", false));
        assertEquals(AuthenticationStatus.SEND_FAILURE, authenticator.login("alice@example.com", null, false));
    }

    @Test
    void userIsRequired() {
        var authenticator = new SecurityAuthenticator();
        assertEquals("user", assertThrows(NullPointerException.class, () -> authenticator.forgetRememberMe(null)).getMessage());
        assertEquals("user", assertThrows(NullPointerException.class, () -> authenticator.revokeLogins(null)).getMessage());
    }

    @Test
    void lastMessageNeedsRequest() {
        var authenticator = new SecurityAuthenticator();
        assertThrows(IllegalStateException.class, authenticator::getLastMessage);
    }

}
