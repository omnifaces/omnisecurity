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
package org.omnifaces.security.test.welcomefile;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.magiclink.TestUsers.ALICE;

import java.net.URI;
import java.net.http.HttpResponse;
import java.util.Map;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;
import org.omnifaces.security.test.magiclink.LinkServlet;
import org.omnifaces.security.test.magiclink.TestUsers;
import org.omnifaces.security.test.magiclink.WhoAmIServlet;

/**
 * A page of a link can be a folder, with or without slash at its end, which the server serves by its welcome file: the page gets the headers which protect the
 * token, and a direct magic link logs in.
 */
public class WelcomeFileIT extends OmniSecurityIT {

    private static final String WEB_APP_END = "</web-app>";
    private static final String WELCOME_FILE = "<welcome-file-list><welcome-file>index.xhtml</welcome-file></welcome-file-list>";
    private static final String UNKNOWN_TOKEN = "?token=unknown";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        var archive = createWebArchiveWithApp(WelcomeFileIT.class).addClasses(LinkServlet.class, TestUsers.class, WhoAmIServlet.class);
        return replaceInWebXml(archive, WEB_APP_END, WELCOME_FILE + WEB_APP_END);
    }

    @Test
    void magicLinkToFolderLogsIn() {
        var link = URI.create(post("link", Map.of("email", ALICE)).body());
        assertEquals("/user/whoami", redirectPath(get("?" + link.getRawQuery())));
        assertTrue(get("user/whoami").body().startsWith(ALICE));
    }

    @Test
    void folderOfLinkGetsHeadersWhichProtectToken() {
        assertProtected(get(UNKNOWN_TOKEN));
        assertProtected(get("reset/" + UNKNOWN_TOKEN));
        assertProtected(get("verify/" + UNKNOWN_TOKEN));
    }

    private static void assertProtected(HttpResponse<String> response) {
        assertEquals(200, response.statusCode());
        assertEquals("strict-origin", response.headers().firstValue("Referrer-Policy").orElse(null));
        assertTrue(response.headers().allValues("Cache-Control").toString().contains("no-store"), () -> response.headers().map().toString());
    }

}
