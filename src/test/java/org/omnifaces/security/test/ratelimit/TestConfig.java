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
package org.omnifaces.security.test.ratelimit;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityOAuthProvider;
import org.omnifaces.security.SecurityOAuthProviderType;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.ProviderMock;

@SecurityConfig(
    loginPage = "/login.xhtml", baseURL = TestConfig.BASE_URL, clientRateLimit = "#{limits.client}", loginRateLimit = TestConfig.LOGIN_RATE_LIMIT, linkRateLimit = TestConfig.LINK_RATE_LIMIT, totpSecretKey = OmniSecurityIT.TOTP_SECRET_KEY, oauthProviders = @SecurityOAuthProvider(
        type = SecurityOAuthProviderType.CUSTOM, name = "custom", clientId = ProviderMock.CLIENT_ID, clientSecret = ProviderMock.CLIENT_SECRET, authorizationURL = ProviderMock.AUTHORIZATION_URL, tokenURL = ProviderMock.TOKEN_URL, userInfoURL = ProviderMock.USER_INFO_URL
    )
)
public class TestConfig {

    static final String BASE_URL = "https://example.com/app";
    static final int MAX_LOGINS = 3;
    static final String LOGIN_RATE_LIMIT = MAX_LOGINS + "/PT1H";
    static final int MAX_LINKS = 2;
    static final String LINK_RATE_LIMIT = MAX_LINKS + "/PT1H";

}
