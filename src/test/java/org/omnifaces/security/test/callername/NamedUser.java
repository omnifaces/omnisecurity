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
package org.omnifaces.security.test.callername;

import java.util.Set;

import org.omnifaces.security.SecurityUser;

/**
 * A user whose caller name is its ID, not its email.
 */
public record NamedUser(String id, String email, String passwordHash) implements SecurityUser {

    @Override
    public String getCallerName() {
        return id;
    }

    @Override
    public Set<String> getCallerGroups() {
        return Set.of();
    }

    @Override
    public String getEmail() {
        return email;
    }

    @Override
    public boolean isEmailVerified() {
        return true;
    }

    @Override
    public String getPasswordHash() {
        return passwordHash;
    }

}
