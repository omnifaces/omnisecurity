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

/**
 * Utilities which take the boilerplate out of Jakarta Security.
 * <p>
 * The settings are on one class of the application, annotated with {@link SecurityConfig}; each has a default. The application implements {@link SecurityUser}
 * on its user entity, and provides a CDI bean of {@link SecurityUserStore}. To store a password, it injects {@link SecurityPasswords} and stores its
 * {@code hash(password)} as the password hash. {@link SecurePassword} checks the strength of a new password by Bean Validation. For remember me, email
 * verification, password reset, magic links and MFA, it implements {@link SecurityToken} on its token entity, and provides a CDI bean of
 * {@link SecurityTokenStore}. To mail the links, it provides a CDI bean of {@link SecurityMailer}. Optionally, a CDI bean of {@link SecurityPasswordHasher}
 * hashes passwords by another algorithm, and one of {@link SecurityRateLimiter} counts the attempts in a store which every node of a cluster shares. Code
 * without Faces injects {@link SecurityAuthenticator}; Faces pages use the {@code security} bean, see {@link SecurityFacade}.
 */
package org.omnifaces.security;
