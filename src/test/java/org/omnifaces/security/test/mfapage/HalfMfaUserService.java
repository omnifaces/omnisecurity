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

import java.util.Locale;

import jakarta.annotation.Priority;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Alternative;

import org.omnifaces.security.test.app.User;
import org.omnifaces.security.test.app.UserService;

/**
 * A user service which can miss a part of MFA, as of an application which implements it only half.
 */
@Alternative
@Priority(1)
@ApplicationScoped
public class HalfMfaUserService extends UserService {

    enum Part {
        NONE,
        SECRET_AS_IS,
        UPDATE_TOTP_TIME_STEP,
        MARK_EMAIL_VERIFIED
    }

    private volatile Part missing = Part.NONE;

    public void setMissing(Part missing) {
        this.missing = missing;
    }

    @Override
    public boolean createTotpSecret(User user, String totpSecret, long timeStep) {
        return super.createTotpSecret(user, missing == Part.SECRET_AS_IS ? totpSecret.toLowerCase(Locale.ROOT) : totpSecret, timeStep);
    }

    @Override
    public boolean markEmailVerified(User user) {
        return missing == Part.MARK_EMAIL_VERIFIED || super.markEmailVerified(user);
    }

    @Override
    public boolean updateTotpTimeStep(User user, long timeStep) {
        if (missing == Part.UPDATE_TOTP_TIME_STEP) {
            throw new UnsupportedOperationException();
        }

        return super.updateTotpTimeStep(user, timeStep);
    }

}
