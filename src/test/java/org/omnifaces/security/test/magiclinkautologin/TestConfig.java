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
package org.omnifaces.security.test.magiclinkautologin;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.test.OmniSecurityIT;

@SecurityConfig(
    loginPage = "/login.xhtml", baseURL = TestConfig.BASE_URL, clientRateLimit = OmniSecurityIT.NO_RATE_LIMIT, magicLinkAutoLogin = "true", tokenParameter = "#{testTenant.tokenParameter}", landingPage = "#{request.isUserInRole('USER') ? '/user/landing' : '/'}"
)
public class TestConfig {

    static final String BASE_URL = "https://example.com/app";
    static final String TOKEN_PARAMETER = "code";
    static final String ROLE_LANDING_PAGE = "/user/landing";

}
