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
package org.omnifaces.security.test.crosssite;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import java.net.http.HttpResponse;
import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * With {@code refuseCrossSiteRequests}, a POST for another site does not reach the servlet, also not as error page: neither when OmniSecurity refuses it, nor
 * when the server does because of a security constraint.
 */
public class CrossSiteIT extends OmniSecurityIT {

    private static final String WEB_APP_END = "</web-app>";
    private static final String WEB_XML_ADDITIONS = """
        <error-page>
            <error-code>403</error-code>
            <location>/action</location>
        </error-page>
        <security-constraint>
            <web-resource-collection>
                <web-resource-name>denied</web-resource-name>
                <url-pattern>/denied/*</url-pattern>
            </web-resource-collection>
            <auth-constraint />
        </security-constraint>
        """;
    private static final String ACTION = "action";
    private static final String POST = "POST";
    private static final String SITE = "Sec-Fetch-Site";
    private static final String ORIGIN = "Origin";
    private static final String FOREIGN_ORIGIN = "https://evil.example";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return replaceInWebXml(createWebArchiveWithApp(CrossSiteIT.class), WEB_APP_END, WEB_XML_ADDITIONS + WEB_APP_END);
    }

    @Test
    void postForOtherSiteIsRefused() {
        assertRefused(postAction(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
        assertRefused(postAction(ORIGIN, FOREIGN_ORIGIN));
        assertRefused(postAction(ORIGIN, "null"));
    }

    @Test
    void postForOtherSiteWhichServerRefusesDoesNotReachErrorPage() {
        assertRefused(post("denied/page", Map.of(), ORIGIN, FOREIGN_ORIGIN));
    }

    @Test
    void postOfApplicationItselfIsAllowed() {
        assertAllowed(POST, postAction(SITE, "same-origin", ORIGIN, "http://localhost:8080"));
        assertAllowed(POST, postAction(ORIGIN, TestConfig.ORIGIN));
        assertAllowed(POST, postAction());
    }

    @Test
    void postOfAdditionalOriginIsAllowed() {
        assertAllowed(POST, postAction(SITE, "same-site", ORIGIN, TestConfig.ADDITIONAL_ORIGIN));
    }

    @Test
    void getForOtherSiteIsAllowed() {
        assertAllowed("GET", get(ACTION, SITE, "cross-site"));
    }

    private HttpResponse<String> postAction(String... headers) {
        return post(ACTION, Map.of(), headers);
    }

    private static void assertAllowed(String method, HttpResponse<String> response) {
        assertEquals(200, response.statusCode());
        assertEquals(method, response.body());
    }

    private static void assertRefused(HttpResponse<String> response) {
        assertEquals(403, response.statusCode());
        assertFalse(response.body().equals(POST));
    }

}
