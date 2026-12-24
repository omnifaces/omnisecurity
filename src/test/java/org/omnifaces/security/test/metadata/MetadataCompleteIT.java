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
package org.omnifaces.security.test.metadata;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIfSystemProperty;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * When {@code web.xml} is {@code metadata-complete}, OmniSecurity still starts, and a page and a Jakarta REST resource which need login still get the redirect
 * and status 401.
 */
// TODO: remove once fixed in every supported version: https://issues.apache.org/jira/browse/TOMEE-4776
@DisabledIfSystemProperty(
    named = "it.server", matches = "tomee", disabledReason = "TomEE switches off CDI for a metadata-complete web.xml, and with it Jakarta Security."
)
public class MetadataCompleteIT extends OmniSecurityIT {

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchive(MetadataCompleteIT.class);
    }

    @Test
    void protectedPageRedirectsToLogin() {
        var response = get("user/page");
        assertEquals(302, response.statusCode());
        assertEquals("/login.xhtml", redirectPath(response));
    }

    @Test
    void protectedRestResourceAnswers401() {
        assertEquals(401, fetch("api/me", ACCEPT, "application/json").statusCode());
    }

}
