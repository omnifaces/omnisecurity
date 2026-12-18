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

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpServletRequest;

/**
 * The name of the token parameter per tenant, by the {@code tenant} parameter of the request: the one of the tenant is its name.
 */
@Named
@RequestScoped
public class TestTenant {

    static final String TENANT = "tenant";

    @Inject
    private HttpServletRequest request;

    public String getTokenParameter() {
        var tenant = request.getParameter(TENANT);
        return tenant == null ? TestConfig.TOKEN_PARAMETER : tenant;
    }

}
