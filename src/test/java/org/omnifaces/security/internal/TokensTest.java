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

import org.junit.jupiter.api.Test;

class TokensTest {

    private static final String EMAIL = "alice@example.com";

    @Test
    void linkTokenIsForEmailItWasGeneratedFor() {
        assertTrue(Tokens.isFor(Tokens.generateFor(EMAIL), EMAIL));
    }

    @Test
    void linkTokenIsForEmailInAnyCase() {
        assertTrue(Tokens.isFor(Tokens.generateFor(EMAIL), EMAIL.toUpperCase()));
    }

    @Test
    void linkTokenIsNotForOtherEmail() {
        assertFalse(Tokens.isFor(Tokens.generateFor(EMAIL), "bob@example.com"));
    }

    @Test
    void textOfLinkCredentialHidesTokenAndPassword() {
        assertEquals("LinkCredential[PASSWORD_RESET]", new LinkCredential(LinkKind.PASSWORD_RESET, "token", "password").toString());
    }

    @Test
    void tokenWithoutCheckIsForNoEmail() {
        assertFalse(Tokens.isFor(Tokens.generate(), EMAIL));
    }

    @Test
    void tokenWithAlteredCheckIsForNoEmail() {
        var token = Tokens.generateFor(EMAIL);
        var altered = token.substring(0, token.length() - 1) + (token.endsWith("A") ? "B" : "A");
        assertFalse(Tokens.isFor(altered, EMAIL));
    }

}
