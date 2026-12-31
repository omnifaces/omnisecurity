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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.Arrays;
import java.util.Optional;

import jakarta.servlet.http.HttpServletRequest;

import org.junit.jupiter.api.Test;

class RateLimitsTest {

    @Test
    void ipv4ClientIsItsAddress() {
        assertEquals("203.0.113.7", RateLimits.clientOf("203.0.113.7"));
    }

    @Test
    void ipv6ClientIsItsNetworkPrefix() {
        assertEquals("2001:db8:1:200:0:0:0:0/56", RateLimits.clientOf("2001:db8:1:2ff:aaaa:bbbb:cccc:dddd"));
        assertEquals(RateLimits.clientOf("2001:db8:1:201::1"), RateLimits.clientOf("[2001:db8:1:2fe::2]"));
    }

    @Test
    void ipv6ClientIgnoresZoneId() {
        assertEquals(RateLimits.clientOf("fe80::1"), RateLimits.clientOf("fe80::1%eth0"));
        assertEquals(RateLimits.clientOf("fe80::1"), RateLimits.clientOf("[fe80::1%25eth0]"));
    }

    @Test
    void ipv4MappedAndNat64ClientIsEmbeddedIpv4Address() {
        assertEquals("203.0.113.7", RateLimits.clientOf("::ffff:203.0.113.7"));
        assertEquals("203.0.113.7", RateLimits.clientOf("64:ff9b::cb00:7107"));
    }

    @Test
    void portOfClientIsIgnored() {
        assertEquals("203.0.113.7", RateLimits.clientOf("203.0.113.7:50001"));
        assertEquals(RateLimits.clientOf("2001:db8::1"), RateLimits.clientOf("[2001:db8::1]:50001"));
        assertEquals(RateLimits.clientOf("fe80::1"), RateLimits.clientOf("[fe80::1%25eth0]:50001"));
        assertEquals("[]", RateLimits.clientOf("[]:50001"));
    }

    @Test
    void unknownClientIsKept() {
        for (var remoteAddr : Arrays.asList(null, "", "unknown", "[", "unknown::1")) {
            assertEquals(remoteAddr, RateLimits.clientOf(remoteAddr));
        }
    }

    @Test
    void nameIsNotResolved() {
        assertEquals("localhost", RateLimits.clientOf("localhost"));
        assertEquals("example.com:8080", RateLimits.clientOf("example.com:8080"));
    }

    @Test
    void wellFormedEmailGetsCounter() {
        assertTrue(RateLimits.isEmail("alice@example.com"));
    }

    @Test
    void malformedEmailGetsNoCounter() {
        assertFalse(RateLimits.isEmail("alice"));
        assertFalse(RateLimits.isEmail("@example.com"));
        assertFalse(RateLimits.isEmail("alice@"));
        assertFalse(RateLimits.isEmail("al@ce@example.com"));
        assertFalse(RateLimits.isEmail("al ice@example.com"));
        assertFalse(RateLimits.isEmail("a".repeat(250) + "@example.com"));
    }

    @Test
    void onlyLimitedLinksToWellFormedEmailCount() {
        var rateLimits = new RateLimits();
        Stubs.inject(rateLimits, "rateLimiter", new FirstUse<>(() -> new MemoryRateLimiter(10)));
        var once = Optional.of(new SecuritySettings.RateLimit(1, Duration.ofMinutes(1)));

        for (var i = 0; i < 2; i++) {
            assertTrue(rateLimits.allowsLinkSend(LinkKind.MAGIC_LINK, Optional.empty(), "alice@example.com"));
            assertTrue(rateLimits.allowsLinkSend(LinkKind.MAGIC_LINK, once, null));
            assertTrue(rateLimits.allowsLinkSend(LinkKind.MAGIC_LINK, once, "alice"));
            assertEquals(i == 0, rateLimits.allowsLinkSend(LinkKind.MAGIC_LINK, once, "alice@example.com"));
        }
    }

    @Test
    void emailChangeCountsByNewEmailAndByCurrentEmailApartFromOtherLinks() {
        var request = Stubs.<HttpServletRequest>stub(HttpServletRequest.class, (method, args) -> null);
        var rateLimits = new RateLimits();
        Stubs.inject(rateLimits, "rateLimiter", new FirstUse<>(() -> new MemoryRateLimiter(10)));
        var once = Optional.of(new SecuritySettings.RateLimit(1, Duration.ofMinutes(1)));
        assertTrue(rateLimits.allowsLinkSend(LinkKind.MAGIC_LINK, once, "alice@example.com"));
        assertTrue(rateLimits.allowsEmailChange(request, once, "alice@example.com", "new@example.com"));
        assertFalse(rateLimits.allowsEmailChange(request, once, "alice@example.com", "other@example.com"));
        assertFalse(rateLimits.allowsEmailChange(request, once, "bob@example.com", "new@example.com"));
        assertTrue(rateLimits.allowsLinkSend(LinkKind.MAGIC_LINK, once, "new@example.com"));
    }

    @Test
    void eachKindOfLinkCountsApart() {
        var rateLimits = new RateLimits();
        Stubs.inject(rateLimits, "rateLimiter", new FirstUse<>(() -> new MemoryRateLimiter(2 * LinkKind.values().length)));
        var once = Optional.of(new SecuritySettings.RateLimit(1, Duration.ofMinutes(1)));

        for (var kind : LinkKind.values()) {
            assertTrue(rateLimits.allowsLinkSend(kind, once, "alice@example.com"), kind::name);
            assertFalse(rateLimits.allowsLinkSend(kind, once, "alice@example.com"), kind::name);
            assertTrue(rateLimits.linkSendOfUser(kind, once).test("alice@example.com"), kind::name);
            assertFalse(rateLimits.linkSendOfUser(kind, once).test("alice@example.com"), kind::name);
        }
    }

    @Test
    void requiredEmailIsNormalizedAndNamesOneMailbox() {
        assertEquals("alice+a@example.com", RateLimits.requireEmail(" Alice+A@Example.com "));

        for (var email : Arrays.asList(null, "", "alice", "a<b@example.com>", "a,b@example.com", "a\0@example.com", "\"a\"@example.com")) {
            assertThrows(IllegalArgumentException.class, () -> RateLimits.requireEmail(email), email);
        }
    }

    @Test
    void tagOfLocalPartIsDropped() {
        assertEquals("john@example.com", RateLimits.withoutTag("john+shop@example.com"));
        assertEquals("john@example.com", RateLimits.withoutTag("john+a+b@example.com"));
    }

    @Test
    void emailWithoutTagStaysAsItIs() {
        assertEquals("john@example.com", RateLimits.withoutTag("john@example.com"));
        assertEquals("+john@example.com", RateLimits.withoutTag("+john@example.com"));
        assertEquals("john@ex+ample.com", RateLimits.withoutTag("john@ex+ample.com"));
    }

}
