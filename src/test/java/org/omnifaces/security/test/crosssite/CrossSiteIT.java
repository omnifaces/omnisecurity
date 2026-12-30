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

import static java.net.URLEncoder.encode;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.concurrent.TimeUnit.SECONDS;
import static java.util.stream.Collectors.joining;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpResponse;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.nio.charset.Charset;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionException;
import java.util.concurrent.CompletionStage;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledIfSystemProperty;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * With a {@code baseURL}, a POST for another site does not reach the servlet, also not as error page: neither when OmniSecurity refuses it, nor when the server
 * does because of a security constraint. A Faces view whose state is not at the server cannot be submitted by a link. A WebSocket handshake for another site
 * does not reach the endpoint.
 */
public class CrossSiteIT extends OmniSecurityIT {

    private static final String REQUEST_ENCODING = "<request-character-encoding>UTF-8</request-character-encoding>";
    private static final String WEB_APP_END = "</web-app>";
    private static final String WEB_XML_ADDITIONS = """
        <context-param>
            <param-name>jakarta.faces.STATE_SAVING_METHOD</param-name>
            <param-value>client</param-value>
        </context-param>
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
    private static final Charset OTHER_CHARSET = Charset.forName("IBM037");
    private static final String ACTION = "action";
    private static final String POST = "POST";
    private static final String SITE = "Sec-Fetch-Site";
    private static final String ORIGIN = "Origin";
    private static final String CONTENT_TYPE = "Content-Type";
    private static final String FOREIGN_ORIGIN = "https://evil.example";
    private static final String REFUSED_HANDSHAKE = "403";
    private static final int TIMEOUT_SECONDS = 10;

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        var archive = replaceInWebXml(createWebArchiveWithApp(CrossSiteIT.class), REQUEST_ENCODING, "");
        return replaceInWebXml(archive, WEB_APP_END, WEB_XML_ADDITIONS + WEB_APP_END);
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

    @Test
    void submitOfFacesViewByLinkIsRefused() {
        for (var page : List.of("stateless.xhtml", "clientstate.xhtml")) {
            var parameters = formParameters(page, Map.of(), "submit");
            var posted = post(page, parameters, SITE, "same-origin");
            assertTrue(posted.body().contains(SubmitForm.SUBMITTED), posted.body());

            var link = page + "?" + parameters.entrySet().stream().map(parameter -> parameter.getKey() + "=" + encode(parameter.getValue(), UTF_8))
                .collect(joining("&"));

            for (var site : List.of("cross-site", "same-origin", "none")) {
                assertRefused(get(link, SITE, site));
            }

            assertRefused(get(link.replace("ViewState", "%56iewState")));
            assertFalse(get(link.replace("&jakarta.faces.ViewState", ";jakarta.faces.ViewState")).body().contains(SubmitForm.SUBMITTED));
        }
    }

    @Test
    void submitOfFacesViewByURLInOtherCharsetDoesNotRunAction() {
        for (var charset : List.of("charset=", "charset =", "CHARSET =", "charset*=", "charsetx=", "charset;x=", "charset=UTF-8;charset=")) {
            var contentType = "text/plain;" + charset + OTHER_CHARSET;
            newBrowser();
            assertDoesNotSubmitInOtherCharset(CONTENT_TYPE, contentType);
            startSession();
            assertDoesNotSubmitInOtherCharset(CONTENT_TYPE, contentType);
        }
    }

    @Test
    void submitOfFacesViewByURLInOtherCharsetOfSessionDoesNotRunAction() {
        for (var charset : List.of("charset=", "charset =", "xcharset=")) {
            newBrowser();
            startSession();
            get("stateless.xhtml", SITE, "same-site", CONTENT_TYPE, "text/plain;" + charset + OTHER_CHARSET);
            assertDoesNotSubmitInOtherCharset();
            assertDoesNotSubmitInOtherCharset(CONTENT_TYPE, "text/plain;charset=UTF-8");
        }
    }

    @Test
    @DisabledIfSystemProperty(
        named = "it.server", matches = "liberty", disabledReason = "Without request encoding, Faces on Open Liberty reads UTF-8 only in a session which posted a form."
    )
    void parametersOfFacesViewAreReadAsUTF8WithoutRequestEncodingOfApplication() {
        var body = get("stateless.xhtml?query=%C3%A9").body();
        assertTrue(body.contains("query: é"), body);
    }

    @Test
    void handshakeForOtherSiteIsRefused() {
        assertEquals(REFUSED_HANDSHAKE, handshake(FOREIGN_ORIGIN));
    }

    @Test
    void handshakeOfApplicationItselfIsAllowed() {
        assertEquals(GreetingEndpoint.GREETING, handshake(baseURL.getProtocol() + "://" + baseURL.getAuthority()));
        assertEquals(GreetingEndpoint.GREETING, handshake(TestConfig.ORIGIN));
        assertEquals(GreetingEndpoint.GREETING, handshake(TestConfig.ADDITIONAL_ORIGIN));
    }

    /**
     * Opens a WebSocket from the given origin, and returns the greeting, or the status when the server refuses the handshake.
     */
    private String handshake(String origin) {
        var greeting = new CompletableFuture<String>();
        var listener = new WebSocket.Listener() {

            @Override
            public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
                greeting.complete(data.toString());
                return null;
            }

        };

        try {
            var uri = URI.create(baseURL.toString().replaceFirst("^http", "ws") + "socket");
            var socket = HttpClient.newHttpClient().newWebSocketBuilder().header(ORIGIN, origin).buildAsync(uri, listener).orTimeout(TIMEOUT_SECONDS, SECONDS)
                .join();

            try {
                return greeting.orTimeout(TIMEOUT_SECONDS, SECONDS).join();
            }
            finally {
                socket.abort();
            }
        }
        catch (CompletionException e) {
            if (e.getCause() instanceof WebSocketHandshakeException refused) {
                return String.valueOf(refused.getResponse().statusCode());
            }

            throw e;
        }
    }

    /**
     * Percent-encodes each byte of the given text in {@link #OTHER_CHARSET}, in which no letter has the byte of ASCII.
     */
    private static String encodeAll(String text) {
        return HexFormat.ofDelimiter("").withPrefix("%").formatHex(text.getBytes(OTHER_CHARSET));
    }

    /**
     * Starts a session, in which Faces keeps the character encoding of a request for later ones.
     */
    private void startSession() {
        get(ACTION);
        assertTrue(cookies().containsKey(SESSION_COOKIE), "session");
    }

    /**
     * Asserts that a link which submits the form in {@link #OTHER_CHARSET} does not run the action, when sent with the given headers.
     */
    private void assertDoesNotSubmitInOtherCharset(String... headers) {
        var query = Stream.of("form_SUBMIT", "1", "form", "form", "jakarta.faces.ViewState", "stateless", "form:submit", "Submit").map(CrossSiteIT::encodeAll)
            .toList();
        var url = "stateless.xhtml?" + IntStream.range(0, query.size()).mapToObj(i -> query.get(i) + (i % 2 == 0 ? "=" : "&")).collect(joining());
        var response = get(url, Stream.concat(Stream.of(SITE, "same-site"), Stream.of(headers)).toArray(String[]::new));
        assertFalse(response.body().contains(SubmitForm.SUBMITTED), () -> List.of(headers) + " " + cookies().keySet());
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
        assertFalse(response.body().contains(SubmitForm.SUBMITTED));
    }

}
