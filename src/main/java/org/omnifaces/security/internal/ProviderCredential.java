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
package org.omnifaces.security.internal;

import jakarta.security.enterprise.credential.Credential;

import org.omnifaces.security.SecurityUser;

/**
 * The credential of a login by a provider, whose user is found already, which {@link LocalAuthenticationMechanism} takes as the first step of a login.
 *
 * @param user The user to whom the login at the provider is linked.
 */
record ProviderCredential(SecurityUser user) implements Credential {
}
