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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

import org.junit.jupiter.api.Test;

/**
 * A remembered URL leads only to a page within the application, also as a browser reads it.
 */
class SavedRequestTest {

    @Test
    void pageWithinApplicationIsAccepted() {
        assertTrue(SavedRequest.isWithinApplication("/app/page?a=1", "/app"));
        assertTrue(SavedRequest.isWithinApplication("/page", ""));
        assertTrue(SavedRequest.isWithinApplication("/app//page", "/app"));
    }

    @Test
    void otherHostIsRefused() {
        for (var url : List.of("//evil.example.com/x", "/\\evil.example.com/x", "/\t/evil.example.com/x", "/x\n", "https://evil.example.com/x")) {
            assertFalse(SavedRequest.isWithinApplication(url, ""), url);
        }
    }

    @Test
    void otherApplicationIsRefused() {
        for (var url : List.of(
            "/other/x", "/app/../other/x", "/app/%2e%2e/other/x", "/app/./x", "/app/%2E/x", "/app/x/..", "/app/%zz", "/app/x\\..\\..\\other", "/app/..;/other",
            "/app/%2e%2e%5cother"
        )) {
            assertFalse(SavedRequest.isWithinApplication(url, "/app"), url);
        }
    }

    @Test
    void dotsWithinSegmentOrQueryAreAccepted() {
        assertTrue(SavedRequest.isWithinApplication("/app/a..b/.x?next=/../y", "/app"));
    }

    @Test
    void refererKeepsOnlyPathAndQuery() {
        assertEquals(Optional.of("/app/page?a=1"), SavedRequest.refererPath("https://evil.example.com/app/page?a=1"));
        assertEquals(Optional.of("//evil.example.com/a"), SavedRequest.refererPath("https://host//evil.example.com/a"));
        assertEquals(Optional.of("/?a=1"), SavedRequest.refererPath("https://host/?a=1"));
    }

    @Test
    void requestedPathIsDecodedWithoutParameters() {
        assertEquals(Optional.of("/reset/"), requestedPath("/app/reset/;jsessionid=1.a"));
        assertEquals(Optional.of("/a b+c/"), requestedPath("/app/a%20b+c/"));
        assertEquals(Optional.of("/"), requestedPath("/app/"));
    }

    @Test
    void malformedOrForeignRequestedPathIsEmpty() {
        for (var url : List.of("/app/%zz", "/other/reset/", "")) {
            assertEquals(Optional.empty(), requestedPath(url), url);
        }
    }

    private static Optional<String> requestedPath(String url) {
        return SavedRequest.requestedPathOf(stub(HttpServletRequest.class, (method, args) -> "getContextPath".equals(method) ? "/app" : url));
    }

    @Test
    void postOfFormRemembersItsPage() {
        assertEquals(Optional.of("/app/form?a=1"), saved(Map.of("Referer", "https://host/app/form?a=1")));
        assertEquals(
            Optional.of("/app/form"), saved(Map.of("Referer", "https://host/app/form", "Sec-Fetch-Dest", "document", "Sec-Fetch-Site", "same-origin"))
        );
    }

    @Test
    void postOfOtherOriginOrWithinFrameIsNotRemembered() {
        for (var site : List.of("cross-site", "same-site", "none")) {
            assertEquals(Optional.empty(), saved(Map.of("Referer", "https://other/app/form", "Sec-Fetch-Site", site)), site);
        }

        assertEquals(Optional.empty(), saved(Map.of("Referer", "https://host/app/form", "Sec-Fetch-Dest", "iframe")));
        assertEquals(Optional.empty(), saved(Map.of()));
    }

    /**
     * Returns the URL which a POST with the given headers saves.
     */
    private static Optional<String> saved(Map<String, String> headers) {
        var attributes = new HashMap<String, Object>();
        var session = stub(HttpSession.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        var request = stub(HttpServletRequest.class, (method, args) -> switch (method) {
            case "getMethod" -> "POST";
            case "getHeader" -> headers.get(args[0]);
            case "getSession" -> session;
            default -> throw new UnsupportedOperationException(method);
        });
        SavedRequest.save(request);
        return SavedRequest.find(request);
    }

    @Test
    void refererWithoutPathIsIgnored() {
        for (var referer : Arrays.asList(null, "https://host", "https://host/", "not a uri", "mailto:x@example.com")) {
            assertEquals(Optional.empty(), SavedRequest.refererPath(referer), referer);
        }
    }

}
