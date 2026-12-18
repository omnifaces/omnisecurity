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
package org.omnifaces.security.test.mfapage;

import java.io.IOException;
import java.time.Instant;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;
import jakarta.inject.Inject;

import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.test.app.TokenService;
import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * The token service of the test app, which on demand fails to store a token of a given type once, for recovery codes the third of a set, or changes the
 * password of the user while it stores a remember me token, as another session may do during a login.
 */
@Alternative
@Priority(1)
@ApplicationScoped
public class FailingTokenService extends TokenService {

    private static final int FAILING_RECOVERY_CODE = 3;
    private static final String FAILURE = "The token store is down.";

    private volatile SecurityTokenType failingType;
    private volatile boolean checked;
    private volatile int countdown;
    private volatile String newPasswordHash;

    @Inject
    private UserService userService;

    /**
     * Fails to store a token of the given type once, by a checked exception, as an interceptor may throw it without declaring it, or by an unchecked one.
     */
    public void failOnce(SecurityTokenType type, boolean checked) {
        this.checked = checked;
        countdown = type == SecurityTokenType.RECOVERY_CODE ? FAILING_RECOVERY_CODE : 1;
        failingType = type;
    }

    /**
     * Gives the user of the next remember me token the given password hash.
     */
    public void changePasswordOnce(String newPasswordHash) {
        this.newPasswordHash = newPasswordHash;
    }

    @Override
    public void persist(User user, String hash, SecurityTokenType type, Instant expires) {
        if (type == failingType && --countdown == 0) {
            failingType = null;
            FailingTokenService.<RuntimeException>fail(checked ? new IOException(FAILURE) : new IllegalStateException(FAILURE));
        }

        super.persist(user, hash, type, expires);

        if (type == SecurityTokenType.REMEMBER_ME && newPasswordHash != null) {
            userService.updatePasswordHash(user, newPasswordHash);
            newPasswordHash = null;
        }
    }

    @SuppressWarnings("unchecked")
    private static <E extends Exception> void fail(Exception failure) throws E {
        throw (E) failure;
    }

}
