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

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.test.OmniSecurityIT;

@SecurityConfig(
    loginPage = "/login", landingPage = "/user/whoami", baseURL = "https://example.com", clientRateLimit = OmniSecurityIT.NO_RATE_LIMIT, loginRateLimit = OmniSecurityIT.NO_RATE_LIMIT, magicLinkPage = "/open", magicLinkAutoLogin = "true", passwordResetPage = "/reset.xhtml", passwordResetAutoLogin = "true", emailVerificationRequired = "false", emailVerificationPage = "/verify", emailVerificationAutoLogin = "true", mfaPage = "/code", totpSecretKey = "#{totpKey.value}"
)
public class TestConfig {
}
