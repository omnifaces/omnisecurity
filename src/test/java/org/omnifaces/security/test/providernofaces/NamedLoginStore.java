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
package org.omnifaces.security.test.providernofaces;

import java.util.List;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;

import org.omnifaces.security.SecurityExternalLoginStore;
import org.omnifaces.security.test.callername.NamedUser;
import org.omnifaces.security.test.callername.NamedUserStore;

/**
 * Links each login to the user whose caller name is its subject.
 */
@ApplicationScoped
public class NamedLoginStore implements SecurityExternalLoginStore<NamedUser> {

    @Inject
    private NamedUserStore userStore;

    @Override
    public Optional<NamedUser> findByExternalLogin(String provider, String subject) {
        return userStore.findByCallerName(subject);
    }

    @Override
    public void linkExternalLogin(NamedUser user, String provider, String subject) {
        throw new UnsupportedOperationException();
    }

    @Override
    public List<String> findProviders(NamedUser user) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void unlinkExternalLogin(NamedUser user, String provider) {
        throw new UnsupportedOperationException();
    }

}
