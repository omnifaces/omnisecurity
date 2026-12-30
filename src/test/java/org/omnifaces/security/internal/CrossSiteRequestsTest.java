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
package org.omnifaces.security.internal;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;
import static org.omnifaces.security.internal.Stubs.stub;

import java.io.IOException;
import java.nio.charset.Charset;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.IntStream;
import java.util.stream.Stream;

import jakarta.servlet.DispatcherType;
import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;

/**
 * A request which changes something is refused when a browser sends it for another site than the origin of the {@code baseURL}, or an additional one. Without
 * {@code baseURL}, only the {@code Sec-Fetch-Site} header tells so.
 */
class CrossSiteRequestsTest {

    private static final String SITE = "Sec-Fetch-Site";
    private static final String ORIGIN = "Origin";
    private static final String HOST = "Host";
    private static final String BASE_ORIGIN = "https://example.com";
    private static final String ADDITIONAL_ORIGIN = "https://app.example.com:8443";
    private static final String FOREIGN_ORIGIN = "https://evil.example";

    private static final String VIEW_STATE = "jakarta.faces.ViewState";
    private static final List<byte[]> PRINTABLE_BYTES_AND_PAIRS = IntStream.rangeClosed(' ', '~').boxed()
        .flatMap(
            first -> Stream.concat(
                Stream.of(new byte[] { first.byteValue() }),
                IntStream.rangeClosed(' ', '~').mapToObj(second -> new byte[] { first.byteValue(), (byte) second })
            )
        ).toList();

    private final Map<String, Object> application = new HashMap<>();
    private final ServletContext context = stub(ServletContext.class, (method, args) -> switch (method) {
        case "getAttribute" -> application.get(args[0]);
        case "setAttribute" -> application.put((String) args[0], args[1]);
        default -> throw new UnsupportedOperationException(method);
    });
    private SecuritySettings settings;
    private String query;
    private Supplier<Map<String, String[]>> parameters = () -> fail("The server must not parse the parameters.");
    private DispatcherType dispatcherType = DispatcherType.REQUEST;
    private int status;
    private boolean errorPage;
    private boolean secure;

    @SecurityConfig(baseURL = "https://EXAMPLE.com:443/app", additionalAllowedOrigins = "https://App.example.com:8443")
    private static class Refusing {
    }

    @SecurityConfig(baseURL = "https://example.com", refuseCrossSiteRequests = "true")
    private static class ExplicitlyRefusing {
    }

    @SecurityConfig(baseURL = "https://example.com", refuseCrossSiteRequests = "false")
    private static class NotRefusing {
    }

    @SecurityConfig(baseURL = "#{config.baseURL}")
    private static class ELBaseURL {
    }

    @SecurityConfig
    private static class WithoutBaseURL {
    }

    @SecurityConfig(refuseCrossSiteRequests = "true")
    private static class ExplicitlyRefusingWithoutBaseURL {
    }

    @SecurityConfig(additionalAllowedOrigins = "https://app.example.com")
    private static class AdditionalOriginWithoutBaseURL {
    }

    @SecurityConfig(baseURL = "https://example.com", refuseCrossSiteRequests = "yes")
    private static class InvalidBoolean {
    }

    @SecurityConfig(baseURL = "https://example.com", additionalAllowedOrigins = { "https://app.example.com", "https://app.example.com/path" })
    private static class OriginWithPath {
    }

    @SecurityConfig(baseURL = "https://example.com", additionalAllowedOrigins = "https://*.example.com")
    private static class OriginWithWildcard {
    }

    @SecurityConfig(baseURL = "https://example.com", additionalAllowedOrigins = "app.example.com")
    private static class OriginWithoutScheme {
    }

    @SecurityConfig(baseURL = "https://example.com", additionalAllowedOrigins = "")
    private static class EmptyOrigin {
    }

    @AfterEach
    void tearDown() {
        if (settings != null) {
            settings.unregister();
        }
    }

    @Test
    void requestOfApplicationItselfIsAllowed() throws IOException {
        configure(Refusing.class);
        assertAllowed("POST", Map.of(SITE, "same-origin", ORIGIN, "http://localhost:8080"));
        assertAllowed("POST", Map.of(SITE, "same-origin", ORIGIN, "null"));
        assertAllowed("POST", Map.of(SITE, "none"));
        assertAllowed("POST", Map.of(ORIGIN, BASE_ORIGIN));
    }

    @Test
    void requestOfAdditionalOriginIsAllowed() throws IOException {
        configure(Refusing.class);
        assertAllowed("POST", Map.of(SITE, "same-site", ORIGIN, ADDITIONAL_ORIGIN));
        assertAllowed("DELETE", Map.of(ORIGIN, ADDITIONAL_ORIGIN));
    }

    @Test
    void requestOfOtherSiteIsRefused() throws IOException {
        configure(Refusing.class);

        for (var method : List.of("POST", "PUT", "PATCH", "DELETE", "post", "OTHER")) {
            assertRefused(method, Map.of(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
        }

        assertRefused("POST", Map.of(ORIGIN, FOREIGN_ORIGIN));
        assertRefused("POST", Map.of(ORIGIN, "null"));
        assertRefused("POST", Map.of(ORIGIN, "http://example.com"));
        assertRefused("POST", Map.of(SITE, "cross-site"));
        assertRefused("POST", Map.of(SITE, "same-site", ORIGIN, "https://other.example.com"));
    }

    @Test
    void requestOfOtherSiteDoesNotReachErrorPageEither() throws IOException {
        configure(Refusing.class);
        assertRefused("POST", Map.of(ORIGIN, FOREIGN_ORIGIN));
        assertTrue(errorPage);
        dispatcherType = DispatcherType.ERROR;
        assertRefused("POST", Map.of(ORIGIN, FOREIGN_ORIGIN));
        assertFalse(errorPage);
        assertAllowed("GET", Map.of(ORIGIN, FOREIGN_ORIGIN));
        assertAllowed("POST", Map.of(ORIGIN, BASE_ORIGIN));
    }

    @Test
    void requestOfOtherClientThanBrowserIsAllowed() throws IOException {
        configure(Refusing.class);
        assertAllowed("POST", Map.of());
    }

    @Test
    void safeMethodIsAllowed() throws IOException {
        configure(Refusing.class);

        for (var method : List.of("GET", "HEAD", "OPTIONS", "TRACE")) {
            assertAllowed(method, Map.of(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
        }
    }

    @Test
    void submitOfFacesViewByURLIsRefusedWhereverItComesFrom() throws IOException {
        configure(Refusing.class);

        for (var parameter : List.of("jakarta.faces.ViewState", "container:jakarta.faces.ViewState", "jakarta.faces.%56iewState")) {
            query = "form=form&%zz=1&" + parameter + "=stateless";

            for (var method : List.of("GET", "HEAD")) {
                assertRefused(method, Map.of(SITE, "cross-site"));
                assertRefused(method, Map.of(SITE, "same-origin"));
                assertRefused(method, Map.of(SITE, "none"));
                assertRefused(method, Map.of());
            }

            assertAllowed("POST", Map.of(SITE, "same-origin"));
        }

        for (var other : List.of("query=jakarta.faces.ViewState", "query=%zz", "%", "", "&&=")) {
            query = other;
            assertAllowed("GET", Map.of(SITE, "cross-site"));
        }
    }

    @Test
    void submitOfFacesViewByURLIsRefusedWhenOnlyServerCanReadIt() throws IOException {
        configure(Refusing.class);

        for (var name : List.of("%91", "a%91", "%00j", "%1B", "%7F", "%81", "%A5", "%c3", "%+0j", "%-0j", "%zz%91", "\u00e9")) {
            query = "form=form&" + name + "=1";
            parameters = () -> Map.of("container:jakarta.faces.ViewState", new String[] { "stateless" });
            assertRefused("GET", Map.of(SITE, "same-site"));
            parameters = () -> Map.of("query", new String[] { "jakarta.faces.ViewState" });
            assertAllowed("GET", Map.of(SITE, "same-site"));
        }
    }

    @Test
    void urlWithOtherCharsetWhichServerCannotReadIsRefused() throws IOException {
        configure(Refusing.class);
        query = "%91=1&%zz=1";

        for (var exception : List.of(new IllegalArgumentException(), new IllegalStateException())) {
            parameters = () -> {
                throw exception;
            };
            assertRefused("GET", Map.of(SITE, "same-site"));
        }
    }

    @Test
    void serverDoesNotParseParametersWithPlainNames() throws IOException {
        configure(Refusing.class);

        for (var plain : List.of("query=%C3%A9", "query=\u00e9", "a%20b%5B%5D=1", "a+b=1", "100%")) {
            query = plain;
            assertAllowed("GET", Map.of(SITE, "same-site"));
        }
    }

    /**
     * The server parses the parameters only when a name has a byte outside printable ASCII, so no charset may spell the view state with printable bytes other
     * than its own.
     */
    @Test
    void noCharsetSpellsViewStateInOtherPrintableASCII() {
        for (var charset : Charset.availableCharsets().values()) {
            var spelled = new HashSet<Integer>();
            var spelledOtherwise = new HashSet<Integer>();

            for (var bytes : PRINTABLE_BYTES_AND_PAIRS) {
                new String(bytes, charset).chars().filter(character -> VIEW_STATE.indexOf(character) >= 0).forEach(character -> {
                    spelled.add(character);

                    if (bytes[0] != character && bytes[bytes.length - 1] != character) {
                        spelledOtherwise.add(character);
                    }
                });
            }

            var complete = VIEW_STATE.chars().allMatch(spelled::contains);
            assertFalse(complete && !spelledOtherwise.isEmpty(), () -> charset + " spells otherwise: " + spelledOtherwise);
        }
    }

    @Test
    void submitOfFacesViewByURLDoesNotReachErrorPageEither() throws IOException {
        configure(Refusing.class);
        query = "jakarta.faces.ViewState=stateless";
        dispatcherType = DispatcherType.ERROR;
        assertRefused("GET", Map.of(SITE, "cross-site"));
        assertFalse(errorPage);
    }

    @Test
    void submitOfFacesViewByURLIsAllowedWhenNotRefusing() throws IOException {
        configure(NotRefusing.class);
        query = "jakarta.faces.ViewState=stateless";
        assertAllowed("GET", Map.of(SITE, "cross-site"));
    }

    @Test
    void handshakeOfOtherOriginIsRefused() throws IOException {
        configure(Refusing.class);
        assertRefused("GET", handshake(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
        assertRefused("GET", handshake(SITE, "same-site", ORIGIN, "http://localhost:9090"));
        assertRefused("GET", handshake(ORIGIN, FOREIGN_ORIGIN));
        assertRefused("GET", handshake(ORIGIN, "null"));
        assertAllowed("GET", handshake(SITE, "same-site", ORIGIN, ADDITIONAL_ORIGIN));
        assertAllowed("GET", handshake(ORIGIN, BASE_ORIGIN));
        assertAllowed("GET", handshake());
    }

    @Test
    void handshakeOfOwnHostIsAllowed() throws IOException {
        for (var type : List.of(Refusing.class, WithoutBaseURL.class)) {
            configure(type);
            assertAllowed("GET", handshake(ORIGIN, "http://localhost:8080"));
            assertAllowed("GET", handshake(ORIGIN, "https://localhost:8080"));
        }

        configure(Refusing.class);
        assertRefused("POST", Map.of(HOST, "localhost:8080", ORIGIN, "http://localhost:8080"));
        secure = true;
        assertAllowed("GET", handshake(ORIGIN, "https://localhost:8080"));
        assertRefused("GET", handshake(ORIGIN, "http://localhost:8080"));
    }

    @Test
    void fetchSiteAloneDecidesOnHandshakeOfOtherHostWithoutBaseURL() throws IOException {
        configure(WithoutBaseURL.class);
        assertRefused("GET", handshake(SITE, "same-site", ORIGIN, FOREIGN_ORIGIN));
        assertAllowed("GET", handshake(ORIGIN, FOREIGN_ORIGIN));
    }

    @Test
    void handshakeIsAllowedWhenNotRefusing() throws IOException {
        configure(NotRefusing.class);
        assertAllowed("GET", handshake(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
    }

    @Test
    void refusingCanBeTurnedOnExplicitly() throws IOException {
        configure(ExplicitlyRefusing.class);
        assertRefused("POST", Map.of(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
    }

    @Test
    void refusingCanBeTurnedOff() throws IOException {
        configure(NotRefusing.class);
        assertAllowed("POST", Map.of(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
    }

    @Test
    void fetchSiteAloneDecidesWithoutBaseURL() throws IOException {
        configure(WithoutBaseURL.class);
        assertRefused("POST", Map.of(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
        assertRefused("POST", Map.of(SITE, "cross-site"));
        assertRefused("POST", Map.of(SITE, "same-site", ORIGIN, "https://app.example.com"));
        assertAllowed("POST", Map.of(SITE, "same-origin", ORIGIN, BASE_ORIGIN));
        assertAllowed("POST", Map.of(SITE, "none"));
        assertAllowed("POST", Map.of(ORIGIN, BASE_ORIGIN));
        assertAllowed("POST", Map.of());
    }

    @Test
    void additionalOriginIsAllowedWithoutBaseURL() throws IOException {
        configure(AdditionalOriginWithoutBaseURL.class);
        assertAllowed("POST", Map.of(SITE, "same-site", ORIGIN, "https://app.example.com"));
        assertRefused("POST", Map.of(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
    }

    @Test
    void refusingCanBeTurnedOnExplicitlyWithoutBaseURL() throws IOException {
        configure(ExplicitlyRefusingWithoutBaseURL.class);
        assertRefused("POST", Map.of(SITE, "cross-site", ORIGIN, FOREIGN_ORIGIN));
    }

    @Test
    void baseURLWithELIsEvaluatedOnlyForForeignRequest() throws IOException {
        configure(ELBaseURL.class);
        assertAllowed("POST", Map.of(SITE, "same-origin", ORIGIN, BASE_ORIGIN));
        assertAllowed("POST", Map.of());
        assertThrows(Throwable.class, () -> refuse("POST", Map.of(ORIGIN, FOREIGN_ORIGIN))); // Unit tests have no EL, so evaluating fails.
    }

    @Test
    void invalidSettingFailsAtStartup() {
        assertInvalid(InvalidBoolean.class, "refuseCrossSiteRequests");

        for (var type : List.of(OriginWithPath.class, OriginWithWildcard.class, OriginWithoutScheme.class, EmptyOrigin.class)) {
            assertInvalid(type, "additionalAllowedOrigins");
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private void configure(Class<?> type) {
        register(type);
        assertDoesNotThrow(() -> settings.resolve());
    }

    private void register(Class<?> type) {
        if (settings != null) {
            settings.unregister();
        }

        settings = SecuritySettings.register(context, type.getAnnotation(SecurityConfig.class));
    }

    private void assertInvalid(Class<?> type, String attribute) {
        register(type);
        var exception = assertThrows(IllegalStateException.class, () -> settings.resolve(), type.getSimpleName());
        assertTrue(exception.getMessage().contains(attribute), exception.getMessage());
    }

    /**
     * Returns the headers of a WebSocket handshake at {@code localhost:8080}, with the given ones, as alternating names and values.
     */
    private static Map<String, String> handshake(String... headers) {
        var handshake = new HashMap<>(Map.of("Upgrade", "websocket", HOST, "localhost:8080"));

        for (var i = 0; i < headers.length; i += 2) {
            handshake.put(headers[i], headers[i + 1]);
        }

        return handshake;
    }

    private void assertAllowed(String method, Map<String, String> headers) throws IOException {
        assertFalse(refuse(method, headers), () -> method + headers);
        assertEquals(0, status);
    }

    private void assertRefused(String method, Map<String, String> headers) throws IOException {
        assertTrue(refuse(method, headers), () -> method + headers);
        assertEquals(HttpServletResponse.SC_FORBIDDEN, status);
    }

    private boolean refuse(String httpMethod, Map<String, String> headers) throws IOException {
        status = 0;
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getMethod" -> httpMethod;
            case "getHeader" -> headers.get(args[0]);
            case "getQueryString" -> query;
            case "getParameterMap" -> parameters.get();
            case "getServletContext" -> context;
            case "getDispatcherType" -> dispatcherType;
            case "isSecure" -> secure;
            default -> throw new UnsupportedOperationException(method);
        });
        return CrossSiteRequests.refuse(request, stub(HttpServletResponse.class, (method, args) -> {
            status = (int) args[0];
            errorPage = "sendError".equals(method);
            return null;
        }));
    }

}
