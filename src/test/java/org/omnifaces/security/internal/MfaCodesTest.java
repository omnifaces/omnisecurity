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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HashSet;

import org.junit.jupiter.api.Test;

class MfaCodesTest {

    @Test
    void generatesTenDifferentRecoveryCodesInGroups() {
        var recoveryCodes = MfaCodes.generateRecoveryCodes();
        assertEquals(10, new HashSet<>(recoveryCodes).size());
        recoveryCodes.forEach(recoveryCode -> assertTrue(recoveryCode.matches("[A-Z2-7]{4}(-[A-Z2-7]{4}){5}"), recoveryCode));
    }

    @Test
    void normalizesSpacesDashesAndCase() {
        assertEquals("123456", MfaCodes.normalize(" 123 456\n"));
        assertEquals("ABCD2345", MfaCodes.normalize("abcd-2345"));
        assertEquals("123456", MfaCodes.normalize("123\u00a0456\u202f"));
        assertEquals("ABCD2345", MfaCodes.normalize("abcd\u20112345\u2013"));
        assertEquals("123456", MfaCodes.normalize("123\u2212456\u200b"));
    }

    @Test
    void onlySixAsciiDigitsAreTotp() {
        assertTrue(MfaCodes.isTotp("012345"));
        assertFalse(MfaCodes.isTotp("12345"));
        assertFalse(MfaCodes.isTotp("1234567"));
        assertFalse(MfaCodes.isTotp("\u0661\u0662\u0663\u0664\u0665\u0666"));
    }

}
