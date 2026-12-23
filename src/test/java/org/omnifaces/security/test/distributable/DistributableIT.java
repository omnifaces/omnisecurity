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
package org.omnifaces.security.test.distributable;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.omnifaces.security.test.distributable.LoginServlet.LOGINS;

import java.util.Collections;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIfSystemProperty;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * In an application which is {@code <distributable/>}, logins at the same time in one session all succeed.
 */
// TODO: remove once fixed in every supported version: https://github.com/wildfly/wildfly/pull/20821
@DisabledIfSystemProperty(
    named = "it.server", matches = "wildfly", disabledReason = "WildFly loses the session of a request when another request changes its ID, in a distributable application only."
)
public class DistributableIT extends OmniSecurityIT {

    private static final String EMAIL = "distributable@example.com";

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return replaceInWebXml(createWebArchiveWithApp(DistributableIT.class), "</web-app>", "<distributable/></web-app>");
    }

    @Test
    void loginsAtSameTimeInOneSessionSucceed() {
        assertEquals(200, post("create", Map.of("email", EMAIL)).statusCode());

        var executor = Executors.newFixedThreadPool(LOGINS);

        try {
            var logins = Stream.generate(() -> CompletableFuture.supplyAsync(() -> post("login", Map.of("email", EMAIL)), executor)).limit(LOGINS).toList();
            var results = logins.stream().map(CompletableFuture::join).map(response -> response.statusCode() + " " + response.body()).toList();
            assertEquals(Collections.nCopies(LOGINS, "200 SUCCESS " + EMAIL), results);
        }
        finally {
            executor.shutdown();
        }
    }

}
