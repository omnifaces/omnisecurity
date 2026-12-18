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
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;

import org.junit.jupiter.api.Test;

/**
 * A stored secret can only be read with its key, as long as it is unchanged, and fits the recommended column.
 */
class TotpSecretsTest {

    private static final int COLUMN_LENGTH = 255;
    private static final SecretKey KEY = key(1);
    private static final SecretKey OTHER_KEY = key(2);

    @Test
    void decryptsWhatItEncrypted() {
        var secret = Totp.generateSecret();
        var stored = TotpSecrets.encrypt(KEY, secret);
        assertFalse(stored.contains(secret), stored);
        assertTrue(stored.length() <= COLUMN_LENGTH, stored);
        assertEquals(secret, TotpSecrets.decrypt(KEY, stored));
    }

    @Test
    void encryptsDifferentlyEachTime() {
        var secret = Totp.generateSecret();
        assertNotEquals(TotpSecrets.encrypt(KEY, secret), TotpSecrets.encrypt(KEY, secret));
    }

    @Test
    void refusesOtherKey() {
        var stored = TotpSecrets.encrypt(KEY, Totp.generateSecret());
        assertThrows(IllegalStateException.class, () -> TotpSecrets.decrypt(OTHER_KEY, stored));
    }

    @Test
    void refusesChangedText() {
        var stored = TotpSecrets.encrypt(KEY, Totp.generateSecret());
        var middle = stored.length() / 2;
        var changed = stored.substring(0, middle) + (stored.charAt(middle) == 'A' ? 'B' : 'A') + stored.substring(middle + 1);

        for (var text : List.of(changed, "v1.!", Totp.generateSecret())) {
            assertThrows(IllegalStateException.class, () -> TotpSecrets.decrypt(KEY, text), text);
        }
    }

    @Test
    void refusesTruncatedText() {
        var stored = TotpSecrets.encrypt(KEY, Totp.generateSecret());

        for (var length = 0; length < stored.length(); length++) {
            var truncated = stored.substring(0, length);
            assertThrows(IllegalStateException.class, () -> TotpSecrets.decrypt(KEY, truncated), truncated);
        }
    }

    @Test
    void decryptsStoredSecretOfVersion1() {
        assertEquals(
            "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP",
            TotpSecrets.decrypt(key(0), "v1.AAECAwQFBgcICQoLwolgBVnOy6mHMAKuzlOGXB4u+83mrsumioO0QL5lVz9aO3S5JbMuWKdDAk2tBBtA")
        );
    }

    private static SecretKey key(int firstByte) {
        var bytes = new byte[32];
        bytes[0] = (byte) firstByte;
        return new SecretKeySpec(bytes, "AES");
    }

}
