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

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Optional;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.AmbiguousResolutionException;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;

import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityRateLimiter;
import org.omnifaces.security.SecurityUserStore;

/**
 * Applies the rate limits of {@link SecurityConfig}: {@link SecurityConfig#clientRateLimit()} to every attempt, {@link SecurityConfig#loginRateLimit()} also to
 * a password login, {@link SecurityConfig#mfaRateLimit()} also to a code, and {@link SecurityConfig#linkRateLimit()} also to the sending of a link. It counts
 * by the {@link SecurityRateLimiter} of the application, else in memory, see {@link MemoryRateLimiter}. A limit per email counts by the given email, and also,
 * silently, by the email of the found user; for a login, by the given email when no user is found. A refusal by the latter does not mark the request, so that
 * it tells nothing about whether the email is registered. It marks a request whose attempt a limit by the client, by the given email or by the user of a code
 * refused.
 */
@ApplicationScoped
public class RateLimits {

    private static final String KEY = RateLimits.class.getName();
    private static final String CLIENT = "omnisecurity:client:";
    private static final String LOGIN = "omnisecurity:login:";
    private static final String LOGIN_USER = "omnisecurity:login-user:";
    private static final String MFA = "omnisecurity:mfa:";
    private static final String LINK = "omnisecurity:link:";
    private static final String LINK_USER = "omnisecurity:link-user:";
    private static final String EMAIL_CHANGE = "omnisecurity:email-change:";
    private static final String KIND_END = ":";
    private static final int MAX_EMAIL_LENGTH = 254;
    private static final String INVALID_EMAIL = "The email must be a valid email address.";
    private static final Pattern ADDRESS_SYNTAX = Pattern.compile("[\\p{Cntrl}<>()\\[\\],;:\\\\\"]"); // RFC 5322 specials: a mailer may read another address.
    private static final char EMAIL_AT = '@';
    private static final char EMAIL_TAG = '+';
    private static final char IPV6_SEPARATOR = ':';
    private static final char ZONE_SEPARATOR = '%';
    private static final char BRACKET_START = '[';
    private static final String BRACKET_END = "]";
    private static final Pattern ADDRESS_WITH_PORT = Pattern.compile("^(\\d{1,3}(?:\\.\\d{1,3}){3}|\\[[^\\]]*\\]):\\d{1,5}$");
    private static final int IPV6_NETWORK_PREFIX_BYTES = 7;
    private static final String IPV6_NETWORK_PREFIX_SUFFIX = "/" + IPV6_NETWORK_PREFIX_BYTES * Byte.SIZE;
    private static final byte[] NAT64_WELL_KNOWN_PREFIX = { 0, 0x64, (byte) 0xff, (byte) 0x9b, 0, 0, 0, 0, 0, 0, 0, 0 }; // RFC 6052: 64:ff9b::/96

    @Inject
    private Instance<SecurityRateLimiter> rateLimiters;

    private final FirstUse<SecurityRateLimiter> rateLimiter = new FirstUse<>(
        () -> rateLimiters.isUnsatisfied() ? new MemoryRateLimiter(SecuritySettings.current().getRateLimitMaxCounters()) : rateLimiters.get()
    );

    /**
     * Counts an attempt by the client of the given request, and returns whether {@link SecurityConfig#clientRateLimit()} lets it through.
     *
     * @param request The request of the attempt.
     * @return Whether {@link SecurityConfig#clientRateLimit()} lets it through.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    boolean allowsClient(HttpServletRequest request) {
        return allows(request, SecuritySettings.of(request.getServletContext()).getClientRateLimit(), CLIENT + clientOf(request.getRemoteAddr()));
    }

    /**
     * Returns the {@link SecurityConfig#loginRateLimit()}, evaluated once per login, so that every count of the login gets the same limit.
     *
     * @param request The request which logs in.
     * @return The {@link SecurityConfig#loginRateLimit()}, or empty when it is {@code 0}.
     */
    Optional<SecuritySettings.RateLimit> loginRateLimit(HttpServletRequest request) {
        return SecuritySettings.of(request.getServletContext()).getLoginRateLimit();
    }

    /**
     * Counts a password login with the given email in the given request, and returns whether the given limit lets it through.
     *
     * @param request The request which logs in.
     * @param limit The {@link SecurityConfig#loginRateLimit()}.
     * @param email The email, in any case and with any surrounding whitespace.
     * @return Whether the given limit lets it through.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    boolean allowsLogin(HttpServletRequest request, Optional<SecuritySettings.RateLimit> limit, String email) {
        return allowsEmail(request, limit, LOGIN, email);
    }

    /**
     * Counts a password login of the user with the given email, found by the email which was given, and returns whether the given limit lets it through,
     * without marking a request. Call it also when no user is found, with the given email, so that its time does not tell whether the email is registered.
     *
     * @param limit The {@link SecurityConfig#loginRateLimit()}.
     * @param email The email of the found user, else the given email.
     * @return Whether the given limit lets it through.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    boolean allowsLoginOfUser(Optional<SecuritySettings.RateLimit> limit, String email) {
        return allowsEmail(null, limit, LOGIN_USER, email);
    }

    /**
     * Counts a code of the user with the given caller unique ID in the given request, and returns whether {@link SecurityConfig#mfaRateLimit()} lets it
     * through.
     *
     * @param request The request with the code.
     * @param callerUniqueId The caller unique ID of the user.
     * @return Whether {@link SecurityConfig#mfaRateLimit()} lets it through.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    boolean allowsMfa(HttpServletRequest request, String callerUniqueId) {
        return allows(request, SecuritySettings.of(request.getServletContext()).getMfaRateLimit(), MFA + Tokens.hash(callerUniqueId));
    }

    /**
     * Counts the sending of a link of the given kind to the given email, by the client of the current request, if any, and returns whether the limits let it
     * through. Each kind has a counter of its own, so that whoever uses up one kind cannot stop the user from getting a link of another kind.
     *
     * @param kind The kind of link.
     * @param limit The {@link SecurityConfig#linkRateLimit()}.
     * @param email The email, in any case and with any surrounding whitespace.
     * @return Whether {@link SecurityConfig#clientRateLimit()} and the given limit let it through.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    boolean allowsLinkSend(LinkKind kind, Optional<SecuritySettings.RateLimit> limit, String email) {
        var request = CurrentExchange.findRequest();
        return (request.isEmpty() || allowsClient(request.get())) && allowsEmail(request.orElse(null), limit, prefixOf(LINK, kind), email);
    }

    /**
     * Returns what counts the sending of a link of the given kind to the user with a given email, found by the email which was given, and tells whether the
     * given limit lets it through, without marking a request. It is for the background, so call this on the thread which asks for the link: it resolves the
     * {@link SecurityRateLimiter} now.
     *
     * @param kind The kind of link.
     * @param limit The {@link SecurityConfig#linkRateLimit()}.
     * @return What counts the sending of a link to the user with a given email, and tells whether the given limit lets it through.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    Predicate<String> linkSendOfUser(LinkKind kind, Optional<SecuritySettings.RateLimit> limit) {
        rateLimiter.get();
        return email -> allowsEmail(null, limit, prefixOf(LINK_USER, kind), email);
    }

    /**
     * Counts the sending of an email change link to the given new email, asked by the user with the given current email, in the current request, and returns
     * whether the given limit lets it through for both. The current email has a counter of its own for this, so that whoever changes an email to it cannot stop
     * its user from changing it.
     *
     * @param request The request of the logged-in user.
     * @param limit The {@link SecurityConfig#linkRateLimit()}.
     * @param email The current email.
     * @param newEmail The new email.
     * @return Whether the given limit lets it through for both.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    boolean allowsEmailChange(HttpServletRequest request, Optional<SecuritySettings.RateLimit> limit, String email, String newEmail) {
        return allowsEmail(request, limit, EMAIL_CHANGE, email) && allowsEmail(request, limit, prefixOf(LINK, LinkKind.EMAIL_CHANGE), newEmail);
    }

    /**
     * Counts the sending of an account deletion link to the user with the given email, in the current request, and returns whether the given limit lets it
     * through.
     *
     * @param request The request of the logged-in user.
     * @param limit The {@link SecurityConfig#linkRateLimit()}.
     * @param email The email of the user.
     * @return Whether the given limit lets it through.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    boolean allowsAccountDeletion(HttpServletRequest request, Optional<SecuritySettings.RateLimit> limit, String email) {
        return allowsEmail(request, limit, prefixOf(LINK, LinkKind.ACCOUNT_DELETION), email);
    }

    /**
     * Counts the use of a link by the client of the current request, if any, and returns whether the limit lets it through.
     *
     * @return Whether {@link SecurityConfig#clientRateLimit()} lets it through; {@code true} outside a request.
     * @throws AmbiguousResolutionException When the application has more than one {@link SecurityRateLimiter}.
     */
    public boolean allowsLinkUse() {
        return CurrentExchange.findRequest().map(this::allowsClient).orElse(true);
    }

    private boolean allowsEmail(HttpServletRequest request, Optional<SecuritySettings.RateLimit> limit, String prefix, String email) {
        if (limit.isEmpty() || email == null) {
            return true;
        }

        var normalized = SecurityUserStore.normalizeEmail(email);
        return !isEmail(normalized) || allows(request, limit, prefix + Tokens.hash(withoutTag(normalized)));
    }

    private boolean allows(HttpServletRequest request, Optional<SecuritySettings.RateLimit> limit, String key) {
        if (limit.isEmpty() || rateLimiter.get().tryAcquire(key, limit.get().maxAttempts(), limit.get().window())) {
            return true;
        }

        if (request != null) {
            request.setAttribute(KEY, Boolean.TRUE);
        }

        return false;
    }

    /**
     * Returns whether a rate limit refused an attempt in the current request.
     *
     * @return Whether a rate limit refused an attempt in the current request.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static boolean isMarked() {
        return CurrentExchange.request().getAttribute(KEY) != null;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String prefixOf(String prefix, LinkKind kind) {
        return prefix + kind.name() + KIND_END;
    }

    /**
     * Returns whether the given normalized email is well-formed enough to get a counter: not too long, with one {@code @} between other characters, and no
     * whitespace within.
     */
    static boolean isEmail(String normalized) {
        var at = normalized.indexOf(EMAIL_AT);
        return normalized.length() <= MAX_EMAIL_LENGTH && at > 0 && at == normalized.lastIndexOf(EMAIL_AT) && at < normalized.length() - 1
            && normalized.chars().noneMatch(Character::isWhitespace);
    }

    /**
     * Returns whether the given normalized email is well-formed, see {@link #isEmail(String)}, and has no character by which a mailer may read another address
     * or more than one, such as {@code a<b@example.com>}.
     */
    static boolean isMailable(String normalized) {
        return isEmail(normalized) && !ADDRESS_SYNTAX.matcher(normalized).find();
    }

    /**
     * Returns the given email, normalized, when it is mailable, see {@link #isMailable(String)}.
     *
     * @param email The email, in any case and with any surrounding whitespace.
     * @return The normalized email.
     * @throws IllegalArgumentException When the email is {@code null} or not mailable.
     */
    public static String requireEmail(String email) {
        var normalized = email == null ? "" : SecurityUserStore.normalizeEmail(email);

        if (!isMailable(normalized)) {
            throw new IllegalArgumentException(INVALID_EMAIL);
        }

        return normalized;
    }

    /**
     * Returns the given well-formed email without the {@code +tag} of its local part, so that the aliases of a mailbox count together.
     */
    static String withoutTag(String email) {
        var at = email.indexOf(EMAIL_AT);
        var tag = email.indexOf(EMAIL_TAG);
        return tag > 0 && tag < at ? email.substring(0, tag) + email.substring(at) : email;
    }

    /**
     * Returns the client of the given remote address: an IPv6 address, without its zone ID, by its {@code /56} network prefix, which one client usually has as
     * a whole; an IPv4-mapped IPv6 address, or one in the NAT64 well-known prefix {@code 64:ff9b::/96}, by its embedded IPv4 address; anything else as it is.
     * The port which some proxies append to an IPv4 address or to an IPv6 address in brackets does not count, as each connection has another one.
     */
    static String clientOf(String remoteAddr) {
        return remoteAddr == null ? null : clientOfAddress(ADDRESS_WITH_PORT.matcher(remoteAddr).replaceFirst("$1"));
    }

    private static String clientOfAddress(String remoteAddr) {
        if (!isIPv6LiteralCandidate(remoteAddr)) {
            return remoteAddr;
        }

        try {
            var address = InetAddress.getByName(stripZoneId(remoteAddr));
            return address instanceof Inet6Address ? ipv6ClientOf(address.getAddress()) : address.getHostAddress();
        }
        catch (UnknownHostException e) {
            return remoteAddr;
        }
    }

    /**
     * Returns whether the given remote address can be parsed as an IPv6 literal: {@link InetAddress#getByName(String)} queries the name service otherwise.
     */
    private static boolean isIPv6LiteralCandidate(String remoteAddr) {
        if (remoteAddr.indexOf(IPV6_SEPARATOR) < 0) {
            return false;
        }

        var first = remoteAddr.charAt(0);
        return HexFormat.isHexDigit(first) || first == IPV6_SEPARATOR || first == BRACKET_START;
    }

    private static String stripZoneId(String remoteAddr) {
        var zone = remoteAddr.indexOf(ZONE_SEPARATOR);
        return zone < 0 ? remoteAddr : remoteAddr.substring(0, zone) + (remoteAddr.endsWith(BRACKET_END) ? BRACKET_END : "");
    }

    private static String ipv6ClientOf(byte[] bytes) throws UnknownHostException {
        var prefixLength = NAT64_WELL_KNOWN_PREFIX.length;

        if (Arrays.equals(bytes, 0, prefixLength, NAT64_WELL_KNOWN_PREFIX, 0, prefixLength)) {
            return InetAddress.getByAddress(Arrays.copyOfRange(bytes, prefixLength, bytes.length)).getHostAddress();
        }

        Arrays.fill(bytes, IPV6_NETWORK_PREFIX_BYTES, bytes.length, (byte) 0);
        return InetAddress.getByAddress(bytes).getHostAddress() + IPV6_NETWORK_PREFIX_SUFFIX;
    }

}
