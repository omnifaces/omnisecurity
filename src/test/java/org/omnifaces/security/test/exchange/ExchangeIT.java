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
package org.omnifaces.security.test.exchange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.omnifaces.security.test.exchange.TestUsers.EMAIL;
import static org.omnifaces.security.test.exchange.TestUsers.PASSWORD;

import java.util.Map;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * {@code SecurityAuthenticator} finds the current request and response itself: the response as a filter of the application in {@code web.xml} wrapped it, so a
 * redirect goes through that wrapper; behind a filter which forwards; in a filter which handles the request itself; and on an error page.
 */
public class ExchangeIT extends OmniSecurityIT {

    private static final String WEB_APP_END = "</web-app>";
    private static final String WEB_XML_ADDITIONS = """
        <filter>
            <filter-name>wrapping</filter-name>
            <filter-class>org.omnifaces.security.test.exchange.WrappingFilter</filter-class>
        </filter>
        <filter-mapping>
            <filter-name>wrapping</filter-name>
            <url-pattern>/*</url-pattern>
        </filter-mapping>
        <filter>
            <filter-name>forwarding</filter-name>
            <filter-class>org.omnifaces.security.test.exchange.ForwardingFilter</filter-class>
        </filter>
        <filter-mapping>
            <filter-name>forwarding</filter-name>
            <url-pattern>/rewritten/*</url-pattern>
        </filter-mapping>
        <filter>
            <filter-name>framework</filter-name>
            <filter-class>org.omnifaces.security.test.exchange.FrameworkFilter</filter-class>
        </filter>
        <filter-mapping>
            <filter-name>framework</filter-name>
            <url-pattern>/framework/*</url-pattern>
        </filter-mapping>
        <error-page>
            <error-code>404</error-code>
            <location>/whoami</location>
        </error-page>
        """;

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return replaceInWebXml(createWebArchiveWithApp(ExchangeIT.class), WEB_APP_END, WEB_XML_ADDITIONS + WEB_APP_END);
    }

    @Test
    void loginAndRedirectRedirectsThroughWrappedResponse() {
        var response = post("login", Map.of("email", EMAIL, "password", PASSWORD));
        assertEquals(302, response.statusCode(), response.body());
        assertEquals("true", response.headers().firstValue(WrappingFilter.WRAPPED).orElse(null), response.headers().map()::toString);
    }

    @Test
    void loginAndRedirectBehindForwardingFilter() {
        var response = post(ForwardingFilter.PREFIX.substring(1) + "/login", Map.of("email", EMAIL, "password", PASSWORD));
        assertEquals(302, response.statusCode(), response.body());
        assertEquals("true", response.headers().firstValue(WrappingFilter.WRAPPED).orElse(null), response.headers().map()::toString);
    }

    @Test
    void errorPageFindsUser() {
        post("login", Map.of("email", EMAIL, "password", PASSWORD));
        var response = get("missing");
        assertEquals(404, response.statusCode());
        assertEquals(EMAIL, response.body());
    }

    @Test
    void loginInFilterWhichHandlesRequestItself() {
        assertEquals(AuthenticationStatus.SUCCESS.name(), post("framework/login", Map.of("email", EMAIL, "password", PASSWORD)).body());
    }

}
