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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

/**
 * The outcome of turning MFA on does not show the recovery codes as text, e.g. in a log. An application which implements MFA only half cannot turn it on.
 */
class MfaTest {

    private static final String RECOVERY_CODE = "ABCD-EFGH";
    private static final String ENCRYPTED = "v1.encrypted";
    private static final long TIME_STEP = 1;

    @Test
    void recoveryCodesDoNotShowAsString() {
        var enabled = new Mfa.Enabled(null, List.of(RECOVERY_CODE), Optional.empty());
        assertFalse(enabled.toString().contains(RECOVERY_CODE), enabled.toString());
    }

    @Test
    void secretIsNotStoredWhenTimeStepCannotBeUpdated() {
        var calls = new ArrayList<String>();
        var userStore = userStore((method, args) -> {
            calls.add(method + " " + args[1]);
            throw new UnsupportedOperationException(method);
        });
        assertThrows(UnsupportedOperationException.class, () -> Mfa.storeSecret(userStore, user(null), ENCRYPTED, TIME_STEP));
        assertEquals(List.of("updateTotpTimeStep 0"), calls);
    }

    @Test
    void userMustReturnStoredSecret() {
        assertDoesNotThrow(() -> Mfa.findStored(storeOf(user(ENCRYPTED)), user(null), ENCRYPTED));

        for (var stored : new SecurityUser[] { user(null), user("v1.encr"), null }) {
            var exception = assertThrows(IllegalStateException.class, () -> Mfa.findStored(storeOf(stored), user(null), ENCRYPTED));
            assertTrue(exception.getMessage().contains("getTotpSecret") && !exception.getMessage().contains(ENCRYPTED), exception.getMessage());
        }
    }

    private static SecurityUser user(String totpSecret) {
        return Stubs.stub(SecurityUser.class, (method, args) -> "getTotpSecret".equals(method) ? totpSecret : "john");
    }

    private static SecurityUserStore<SecurityUser> storeOf(SecurityUser user) {
        return userStore((method, args) -> Optional.ofNullable(user));
    }

    @SuppressWarnings("unchecked")
    private static SecurityUserStore<SecurityUser> userStore(Stubs.MethodHandler handler) {
        return Stubs.stub(SecurityUserStore.class, handler);
    }

}
