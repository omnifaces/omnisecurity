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
package org.omnifaces.security;

/**
 * Stores a new user during {@link SecurityAuthenticator#signUp(String, String, SecurityUserCreator)}. Implement it by a lambda, which also carries the other
 * fields of the sign-up form, e.g. the name.
 */
@FunctionalInterface
public interface SecurityUserCreator {

    /**
     * Stores a new user with the given email, not verified yet, and the given password hash. It must have committed when it returns: the link is made in
     * another thread. When another request stored the same email meanwhile, let the unique constraint of the database throw.
     * <p>
     * It is called only for an email which is not in use by {@link SecurityUserStore#isEmailInUse(String)}, so a failure by any other field, e.g. a name which
     * is too long, tells that the email is not registered. Validate those fields before the sign-up.
     *
     * @param email The email, normalized by {@link SecurityUserStore#normalizeEmail(String)}. Store it so that {@link SecurityUserStore#findByEmail(String)}
     * finds the user by it: when that normalizes further, e.g. drops a {@code +tag}, store it normalized the same way.
     * @param passwordHash The password hash. Store it as is.
     * @return Whether the user is stored; {@code false} when the application refuses the email, e.g. because of its domain. No mail is sent then.
     */
    boolean create(String email, String passwordHash);

}
