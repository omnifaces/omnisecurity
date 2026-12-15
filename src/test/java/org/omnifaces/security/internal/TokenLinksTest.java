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
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.internal.Stubs.stub;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.junit.jupiter.api.Test;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityToken;
import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.SecurityUserStore;

class TokenLinksTest {

    private static final String EMAIL = "alice@example.com";
    private static final String TOKEN = Tokens.generateFor(EMAIL);

    private boolean emailVerified;
    private String email = EMAIL;
    private final SecurityUser user = stub(SecurityUser.class, (method, args) -> switch (method) {
        case "isEmailVerified" -> emailVerified;
        case "getEmail" -> email;
        default -> throw new UnsupportedOperationException(method);
    });
    private final List<String> calls = new ArrayList<>();

    @Test
    void validTokenGivesUserAndIsDeleted() {
        assertSame(user, TokenLinks.verify(store(true), userStore(), LinkKind.MAGIC_LINK, TOKEN).orElseThrow());
        assertEquals(List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.MAGIC_LINK, "delete " + Tokens.hash(TOKEN)), calls);
    }

    @Test
    void tokenWhichAnotherCallDeletedGivesNoUser() {
        assertTrue(TokenLinks.verify(store(false), userStore(), LinkKind.MAGIC_LINK, TOKEN).isEmpty());
    }

    @Test
    void emptyOrNullTokenGivesNoUserWithoutStore() {
        assertTrue(TokenLinks.verify(store(true), userStore(), LinkKind.MAGIC_LINK, "").isEmpty());
        assertTrue(TokenLinks.verify(store(true), userStore(), LinkKind.MAGIC_LINK, null).isEmpty());
        assertTrue(calls.isEmpty(), calls::toString);
    }

    @Test
    void tokenForEarlierEmailGivesNoUserAndIsNotUsed() {
        email = "changed@example.com";
        assertTrue(TokenLinks.verify(store(true), userStore(), LinkKind.EMAIL_VERIFICATION, TOKEN).isEmpty());
        assertEquals(List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.EMAIL_VERIFICATION), calls);
    }

    @Test
    void emailVerificationTokenMarksUnverifiedEmailVerifiedBeforeDeletingToken() {
        assertSame(user, TokenLinks.verify(store(true), userStore(), LinkKind.EMAIL_VERIFICATION, TOKEN).orElseThrow());
        assertEquals(
            List.of("find " + Tokens.hash(TOKEN) + " " + SecurityTokenType.EMAIL_VERIFICATION, "markEmailVerified", "delete " + Tokens.hash(TOKEN)), calls
        );
    }

    @Test
    void emailVerificationTokenDoesNotMarkVerifiedEmailAgain() {
        TokenLinks.verify(store(true), userStore(), LinkKind.EMAIL_VERIFICATION, TOKEN);
        emailVerified = true;
        calls.clear();
        TokenLinks.verify(store(true), userStore(), LinkKind.EMAIL_VERIFICATION, TOKEN);
        assertFalse(calls.contains("markEmailVerified"), calls::toString);
    }

    @Test
    @SuppressWarnings("unchecked")
    void failingMarkLeavesEmailVerificationTokenUsable() {
        SecurityUserStore<SecurityUser> failing = stub(SecurityUserStore.class, (method, args) -> {
            throw new IllegalStateException(method);
        });
        assertThrows(IllegalStateException.class, () -> TokenLinks.verify(store(true), failing, LinkKind.EMAIL_VERIFICATION, TOKEN));
        assertFalse(calls.stream().anyMatch(call -> call.startsWith("delete")), calls::toString);
    }

    @Test
    void magicLinkTokenDoesNotMarkEmailVerified() {
        TokenLinks.verify(store(true), userStore(), LinkKind.MAGIC_LINK, TOKEN);
        assertFalse(calls.contains("markEmailVerified"), calls::toString);
    }

    @Test
    void magicLinkIsOnlyForVerifiedEmailWhenRequired() {
        assertFalse(LinkKind.MAGIC_LINK.isFor(user, true));
        assertTrue(LinkKind.MAGIC_LINK.isFor(user, false));
        emailVerified = true;
        assertTrue(LinkKind.MAGIC_LINK.isFor(user, true));
    }

    @Test
    void emailVerificationLinkIsOnlyForUnverifiedEmail() {
        assertTrue(LinkKind.EMAIL_VERIFICATION.isFor(user, true));
        emailVerified = true;
        assertFalse(LinkKind.EMAIL_VERIFICATION.isFor(user, true));
        assertFalse(LinkKind.EMAIL_VERIFICATION.isFor(user, false));
    }

    @Test
    void magicLinkIsGetOfPageWithToken() {
        withSettings(context -> {
            assertEquals(Optional.of(LinkKind.MAGIC_LINK), TokenLinks.kindOf(request(context, "GET", "/login.xhtml", "mode=link&token=x", "x")));
            assertFalse(TokenLinks.kindOf(request(context, "POST", "/login.xhtml", "mode=link&token=x", "x")).isPresent());
            assertFalse(TokenLinks.kindOf(request(context, "GET", "/other.xhtml", "token=x", "x")).isPresent());
            assertFalse(TokenLinks.kindOf(request(context, "GET", "/login.xhtml", "mode=link", null)).isPresent());
            assertFalse(TokenLinks.kindOf(request(context, "GET", "/login.xhtml", null, null)).isPresent());
        });
    }

    @Test
    void encodedParameterNameIsMagicLink() {
        withSettings(
            context -> assertEquals(Optional.of(LinkKind.MAGIC_LINK), TokenLinks.kindOf(request(context, "GET", "/login.xhtml", "mode=link&%74oken=x", "x")))
        );
    }

    @Test
    void noMagicLinkWithoutBaseURL() {
        withSettings(NoBaseURL.class, context -> assertFalse(TokenLinks.kindOf(request(context, "GET", "/login.xhtml", "mode=link&token=x", "x")).isPresent()));
    }

    @Test
    void encodedPageIsComparedDecoded() {
        withSettings(
            EncodedPage.class,
            context -> assertEquals(Optional.of(LinkKind.MAGIC_LINK), TokenLinks.kindOf(request(context, "GET", "/log in.xhtml", "token=x", "x")))
        );
    }

    @Test
    void invalidPageFailsWithConfigurationMessage() {
        withSettings(UnencodedPage.class, context -> {
            var request = request(context, "GET", "/search", "q=50%25", null);
            var exception = assertThrows(IllegalStateException.class, () -> TokenLinks.kindOf(request));
            assertTrue(exception.getMessage().startsWith("@SecurityConfig(magicLinkPage)"), exception::getMessage);
        });
    }

    @Test
    void linkOfPageOfBothTypesIsMagicLink() {
        withSettings(
            context -> assertEquals(
                Optional.of(LinkKind.MAGIC_LINK), TokenLinks.kindOf(request(context, "GET", "/login.xhtml", "token=x", "x"))
            )
        );
    }

    @Test
    void emailVerificationLinkIsGetOfItsPageWithToken() {
        withSettings(OwnEmailVerificationPage.class, context -> {
            assertEquals(Optional.of(LinkKind.EMAIL_VERIFICATION), TokenLinks.kindOf(request(context, "GET", "/verify.xhtml", "token=x", "x")));
            assertEquals(Optional.of(LinkKind.MAGIC_LINK), TokenLinks.kindOf(request(context, "GET", "/login.xhtml", "token=x", "x")));
            assertFalse(TokenLinks.kindOf(request(context, "POST", "/verify.xhtml", "token=x", "x")).isPresent());
        });
    }

    @Test
    void openedEmailVerificationPageIsNotStoredAndDoesNotLogInDirectly() {
        var headers = new HashMap<String, List<String>>();
        var response = stub(HttpServletResponse.class, (method, args) -> switch (method) {
            case "setHeader", "addHeader" -> headers.put((String) args[0], List.of((String) args[1]));
            default -> throw new UnsupportedOperationException(method);
        });

        withSettings(OwnEmailVerificationPage.class, context -> {
            try {
                assertFalse(LinkOpener.open(request(context, "GET", "/verify.xhtml", "token=x", "x"), response));
            }
            catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });

        assertEquals(List.of("no-store"), headers.get("Cache-Control"));
        assertEquals(List.of("no-referrer"), headers.get("Referrer-Policy"));
    }

    @Test
    void openedPageKeepsEarlierContentSecurityPolicyAndIsNotStored() {
        var headers = new HashMap<String, List<String>>();
        headers.put("Content-Security-Policy", new ArrayList<>(List.of("script-src 'self'")));
        var response = stub(HttpServletResponse.class, (method, args) -> switch (method) {
            case "setHeader" -> headers.put((String) args[0], new ArrayList<>(List.of((String) args[1])));
            case "addHeader" -> headers.computeIfAbsent((String) args[0], name -> new ArrayList<>()).add((String) args[1]);
            default -> throw new UnsupportedOperationException(method);
        });

        withSettings(context -> {
            try {
                assertFalse(LinkOpener.open(request(context, "GET", "/login.xhtml", "mode=link&token=x", "x"), response));
            }
            catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        });

        assertEquals(List.of("script-src 'self'", "frame-ancestors 'none'"), headers.get("Content-Security-Policy"));
        assertEquals(List.of("no-store"), headers.get("Cache-Control"));
    }

    @SuppressWarnings("unchecked")
    private SecurityUserStore<SecurityUser> userStore() {
        return stub(SecurityUserStore.class, (method, args) -> switch (method) {
            case "markEmailVerified" -> {
                calls.add(method);
                yield null;
            }
            default -> throw new UnsupportedOperationException(method);
        });
    }

    @SuppressWarnings("unchecked")
    private SecurityTokenStore<SecurityUser> store(boolean deletes) {
        SecurityToken<SecurityUser> token = stub(SecurityToken.class, (method, args) -> switch (method) {
            case "getUser" -> user;
            default -> throw new UnsupportedOperationException(method);
        });
        return stub(SecurityTokenStore.class, (method, args) -> switch (method) {
            case "find" -> {
                calls.add("find " + args[0] + " " + args[1]);
                yield Optional.of(token);
            }
            case "delete" -> {
                calls.add("delete " + args[0]);
                yield deletes;
            }
            default -> throw new UnsupportedOperationException(method);
        });
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkPage = "/login.xhtml?mode=link")
    private static final class PageWithQuery {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkDirect = "true", emailVerificationPage = "/verify.xhtml")
    private static final class OwnEmailVerificationPage {
    }

    @SecurityConfig(magicLinkPage = "/login.xhtml?mode=link")
    private static final class NoBaseURL {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkPage = "/log%20in.xhtml")
    private static final class EncodedPage {
    }

    @SecurityConfig(baseURL = "https://example.com/app", magicLinkPage = "/log in.xhtml")
    private static final class UnencodedPage {
    }

    private static void withSettings(Consumer<ServletContext> test) {
        withSettings(PageWithQuery.class, test);
    }

    private static void withSettings(Class<?> type, Consumer<ServletContext> test) {
        var attributes = new HashMap<String, Object>();
        var context = stub(ServletContext.class, (method, args) -> switch (method) {
            case "getAttribute" -> attributes.get(args[0]);
            case "setAttribute" -> attributes.put((String) args[0], args[1]);
            default -> throw new UnsupportedOperationException(method);
        });
        var settings = SecuritySettings.register(context, type.getAnnotation(SecurityConfig.class));

        try {
            test.accept(context);
        }
        finally {
            settings.unregister();
        }
    }

    private static HttpServletRequest request(ServletContext context, String method, String servletPath, String query, String token) {
        return stub(HttpServletRequest.class, (name, args) -> switch (name) {
            case "getMethod" -> method;
            case "getQueryString" -> query;
            case "getServletContext" -> context;
            case "getServletPath" -> servletPath;
            case "getPathInfo" -> null;
            case "getParameter" -> "token".equals(args[0]) ? token : null;
            default -> throw new UnsupportedOperationException(name);
        });
    }

}
