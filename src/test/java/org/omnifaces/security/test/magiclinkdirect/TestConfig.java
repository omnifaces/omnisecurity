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
package org.omnifaces.security.test.magiclinkdirect;

import org.omnifaces.security.SecurityConfig;

@SecurityConfig(
    baseURL = TestConfig.BASE_URL, magicLinkDirect = "true", magicLinkParameter = TestConfig.MAGIC_LINK_PARAMETER, landingPage = "#{request.isUserInRole('USER') ? '/user/landing' : '/'}"
)
public class TestConfig {

    static final String BASE_URL = "https://example.com/app";
    static final String MAGIC_LINK_PARAMETER = "code";
    static final String ROLE_LANDING_PAGE = "/user/landing";

}
