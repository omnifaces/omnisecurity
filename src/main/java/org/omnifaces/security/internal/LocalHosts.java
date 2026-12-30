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

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Tells whether a host is this machine itself, or a local one: that, {@code *.local}, or a private, link-local or CGNAT address. It only looks at the name, and
 * never resolves it.
 */
final class LocalHosts {

    private static final String LOCALHOST = "localhost";
    private static final String LOCALHOST_SUFFIX = ".localhost";
    private static final String MDNS_SUFFIX = ".local";
    private static final Set<String> IPV6_LOOPBACK = Set.of("::1", "0:0:0:0:0:0:0:1");
    private static final Pattern TRAILING_DOT = Pattern.compile("\\.$");
    private static final Pattern IPV6_BRACKETS = Pattern.compile("^\\[|\\]$");
    private static final Pattern LOCAL_IPV6 = Pattern.compile("^(?:fe[89ab][0-9a-f]|f[cd][0-9a-f]{2}):");
    private static final Pattern OCTET = Pattern.compile("0|[1-9]\\d{0,2}");
    private static final int IPV4_OCTETS = 4;
    private static final int MAX_OCTET = 255;

    /**
     * IPv4 addresses whose first octet is {@code first}, and second octet from {@code secondFrom} to {@code secondTo}.
     */
    private record Range(int first, int secondFrom, int secondTo) {

        boolean contains(int a, int b) {
            return a == first && b >= secondFrom && b <= secondTo;
        }

    }

    private static final List<Range> LOOPBACK_IPV4 = List.of(new Range(127, 0, MAX_OCTET));

    /** Private (RFC 1918), CGNAT (RFC 6598) and link-local IPv4 addresses. */
    private static final List<Range> LOCAL_IPV4 = List.of(
        new Range(10, 0, MAX_OCTET), new Range(172, 16, 31), new Range(192, 168, 168), new Range(100, 64, 127), new Range(169, 254, 254)
    );

    private LocalHosts() {
        throw new AssertionError();
    }

    /**
     * Returns whether the given host is this machine itself: {@code localhost}, {@code *.localhost}, or a loopback address.
     *
     * @param host The host, e.g. as {@link java.net.URI#getHost()} returns it; an IPv6 address may be in brackets.
     * @return Whether the given host is this machine itself.
     */
    static boolean isLoopback(String host) {
        return isLoopbackName(normalize(host));
    }

    /**
     * Returns whether the given host is a local one. Only a complete IPv4 address without leading zeros counts as address, so {@code 10.0.0.1.example.com} and
     * {@code 010.0.0.1} do not.
     *
     * @param host The host, e.g. as {@link java.net.URI#getHost()} returns it; an IPv6 address may be in brackets.
     * @return Whether the given host is a local one.
     */
    static boolean isLocal(String host) {
        var name = normalize(host);
        return isLoopbackName(name) || name.endsWith(MDNS_SUFFIX) || LOCAL_IPV6.matcher(addressOf(name)).find() || isWithin(LOCAL_IPV4, name);
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static String normalize(String host) {
        return TRAILING_DOT.matcher(host.toLowerCase(Locale.ROOT)).replaceFirst("");
    }

    private static boolean isLoopbackName(String name) {
        return LOCALHOST.equals(name) || name.endsWith(LOCALHOST_SUFFIX) || IPV6_LOOPBACK.contains(addressOf(name)) || isWithin(LOOPBACK_IPV4, name);
    }

    private static String addressOf(String name) {
        return IPV6_BRACKETS.matcher(name).replaceAll("");
    }

    /**
     * Returns whether the given name is an IPv4 address within one of the given ranges.
     */
    private static boolean isWithin(List<Range> ranges, String name) {
        var octets = name.split("\\.", -1);

        if (octets.length != IPV4_OCTETS) {
            return false;
        }

        var numbers = new int[IPV4_OCTETS];

        for (var i = 0; i < IPV4_OCTETS; i++) {
            if (!OCTET.matcher(octets[i]).matches() || (numbers[i] = Integer.parseInt(octets[i])) > MAX_OCTET) {
                return false;
            }
        }

        return ranges.stream().anyMatch(range -> range.contains(numbers[0], numbers[1]));
    }

}
