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
 * Built-in login security best practices for Jakarta EE.
 * <p>
 * The application provides:
 * <ul>
 * <li>{@link SecurityConfig} on one of its classes, for the settings; each has a default.</li>
 * <li>{@link SecurityUser} on its user entity, and a CDI bean of {@link SecurityUserStore}.</li>
 * <li>{@link SecurityToken} on its token entity, and a CDI bean of {@link SecurityTokenStore}: only for remember me, email verification, password reset, email
 * change, magic links, account deletion and MFA.</li>
 * <li>A CDI bean of {@link SecurityExternalLoginStore}: only for login by the {@link SecurityConfig#oauthProviders()}, such as Google.</li>
 * <li>A CDI bean of {@link SecurityMailer}: only to mail the security token based links: email verification, password reset, email change, magic links and
 * account deletion, and a notice of each {@link SecurityLoginChange}.</li>
 * <li>A CDI bean of {@link SecurityPasswordHasher}: fully optional, to hash passwords by another algorithm than the built-in PBKDF2.</li>
 * <li>CDI beans of {@link SecurityLegacyPasswordHasher}: only to keep verifying the password hashes of a former system or algorithm.</li>
 * <li>A CDI bean of {@link SecurityRateLimiter}: fully optional, to count attempts in a store which every node of a cluster shares; else each node counts in
 * memory.</li>
 * <li>A CDI bean of {@link SecurityOAuthUserFinder}: fully optional, for a provider whose user info is no plain JSON object.</li>
 * </ul>
 * <p>
 * The application uses:
 * <ul>
 * <li>The {@code security} bean in Faces pages and in the expressions of {@link SecurityConfig}, see {@link SecurityFacade}.</li>
 * <li>{@link SecurityAuthenticator} in code without Faces, and to sign up a user, whom a {@link SecurityUserCreator} stores.</li>
 * <li>{@link SecurityPasswords} to hash a password to store, e.g. when it signs up users by itself.</li>
 * <li>{@link SecurePassword} to check the strength of a new password by Jakarta Validation.</li>
 * </ul>
 */
package org.omnifaces.security;
