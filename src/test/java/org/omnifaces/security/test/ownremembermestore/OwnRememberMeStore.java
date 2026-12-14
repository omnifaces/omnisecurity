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
package org.omnifaces.security.test.ownremembermestore;

import java.util.Set;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.security.enterprise.CallerPrincipal;
import jakarta.security.enterprise.credential.RememberMeCredential;
import jakarta.security.enterprise.identitystore.CredentialValidationResult;
import jakarta.security.enterprise.identitystore.RememberMeIdentityStore;

/**
 * A {@link RememberMeIdentityStore} of the application, next to the one of OmniSecurity.
 */
@ApplicationScoped
public class OwnRememberMeStore implements RememberMeIdentityStore {

    @Override
    public String generateLoginToken(CallerPrincipal callerPrincipal, Set<String> groups) {
        return null;
    }

    @Override
    public CredentialValidationResult validate(RememberMeCredential credential) {
        return CredentialValidationResult.INVALID_RESULT;
    }

    @Override
    public void removeLoginToken(String token) {
        // Stores nothing.
    }

}
