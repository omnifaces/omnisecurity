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
package org.omnifaces.security.test.hasher;

import jakarta.enterprise.context.ApplicationScoped;

import org.omnifaces.security.SecurityPasswordHasher;

/**
 * A hasher of the application, which still reads the short hashes of a former one. Not secure: it only proves that OmniSecurity uses it.
 */
@ApplicationScoped
public class TestPasswordHasher implements SecurityPasswordHasher {

    private static final String PREFIX = "test:";
    private static final String FORMER_PREFIX = "former:";

    @Override
    public String hash(String password) {
        return PREFIX + reverse(password);
    }

    @Override
    public boolean verify(String password, String hash) {
        return hash.equals(hash(password)) || hash.equals(former(password));
    }

    @Override
    public boolean needsRehash(String hash) {
        return hash.startsWith(FORMER_PREFIX);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    static String former(String password) {
        return FORMER_PREFIX + Integer.toHexString(password.hashCode());
    }

    private static String reverse(String password) {
        return new StringBuilder(password).reverse().toString();
    }

}
