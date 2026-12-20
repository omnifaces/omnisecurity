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
package org.omnifaces.security.test.noexternalloginstore.control;

import java.util.List;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;

import org.omnifaces.security.SecurityExternalLoginStore;
import org.omnifaces.security.SecurityUser;

@ApplicationScoped
public class StubExternalLoginStore implements SecurityExternalLoginStore<SecurityUser> {

    @Override
    public Optional<SecurityUser> findByExternalLogin(String provider, String subject) {
        return Optional.empty();
    }

    @Override
    public void linkExternalLogin(SecurityUser user, String provider, String subject) {
        throw new UnsupportedOperationException();
    }

    @Override
    public List<String> findProviders(SecurityUser user) {
        return List.of();
    }

    @Override
    public void unlinkExternalLogin(SecurityUser user, String provider) {
        throw new UnsupportedOperationException();
    }

}
