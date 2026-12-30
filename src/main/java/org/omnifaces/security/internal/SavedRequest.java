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

import static jakarta.servlet.RequestDispatcher.FORWARD_QUERY_STRING;
import static jakarta.servlet.RequestDispatcher.FORWARD_REQUEST_URI;
import static java.nio.charset.StandardCharsets.UTF_8;
import static java.util.logging.Level.FINE;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URLDecoder;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import java.util.logging.Logger;
import java.util.regex.Pattern;

import jakarta.servlet.http.HttpServletRequest;

/**
 * Remembers in the session the page which needed login, so that the caller can continue to it after login.
 */
public final class SavedRequest {

    private static final Logger logger = Logger.getLogger(SavedRequest.class.getName());

    private static final String KEY = SavedRequest.class.getName();
    private static final String GET = "GET";
    private static final String FETCH_DESTINATION = "Sec-Fetch-Dest";
    private static final String DOCUMENT = "document";
    private static final String FETCH_SITE = "Sec-Fetch-Site";
    private static final String SAME_ORIGIN = "same-origin";
    private static final String REFERER = "Referer";
    private static final String DOT = ".";
    private static final String DOT_DOT = "..";
    private static final String ROOT = "/";
    private static final Pattern SEGMENT_SEPARATOR = Pattern.compile("[/\\\\]");
    private static final Pattern PATH_PARAMETERS = Pattern.compile(";[^/]*");
    private static final String PLUS = "+";
    private static final String ENCODED_PLUS = "%2B";
    private static final char SPACE = ' ';
    private static final char DELETE = 0x7f;

    private SavedRequest() {
        throw new AssertionError();
    }

    /**
     * Remembers the given URL.
     *
     * @param request The current request.
     * @param url The URL, as {@link #find(HttpServletRequest)} returned it.
     */
    public static void save(HttpServletRequest request, String url) {
        request.getSession().setAttribute(KEY, url);
    }

    /**
     * Remembers the URL of the given request, as the browser requested it also behind a forward, when it is a GET request for a page. A browser which loads
     * e.g. an image says so by the {@code Sec-Fetch-Dest} header. Of any other request, such as the POST of a form, it remembers the page which sent it, see
     * {@link #saveReferer(HttpServletRequest)}, unless that is a page of another origin.
     *
     * @param request The request which needs login.
     */
    static void save(HttpServletRequest request) {
        var destination = request.getHeader(FETCH_DESTINATION);

        if (destination != null && !DOCUMENT.equals(destination)) {
            return;
        }

        if (GET.equals(request.getMethod())) {
            var forwarded = request.getAttribute(FORWARD_REQUEST_URI);
            var path = forwarded == null ? request.getRequestURI() : forwarded.toString();
            var query = forwarded == null ? request.getQueryString() : request.getAttribute(FORWARD_QUERY_STRING);
            save(request, query == null ? path : path + "?" + query);
            return;
        }

        var site = request.getHeader(FETCH_SITE);

        if (site == null || SAME_ORIGIN.equals(site)) {
            saveReferer(request);
        }
    }

    /**
     * Remembers the path and query string of the {@code Referer} of the given request, which is the page of a Faces ajax request or a form.
     *
     * @param request The request which needs login.
     */
    static void saveReferer(HttpServletRequest request) {
        refererPath(request.getHeader(REFERER)).ifPresent(url -> save(request, url));
    }

    /**
     * Returns the URL to return to from elsewhere: the path and query string of the {@code Referer} of the given request when it is within this application,
     * else the configured landing page.
     *
     * @param request The current request.
     * @return The URL to return to.
     */
    static String returnURL(HttpServletRequest request) {
        return refererPath(request.getHeader(REFERER)).filter(url -> isWithinApplication(url, request.getContextPath()))
            .orElseGet(() -> SecuritySettings.urlOf(request, SecuritySettings::getLandingPage));
    }

    /**
     * Returns the remembered URL.
     *
     * @param request The current request.
     * @return The remembered URL, if any.
     */
    public static Optional<String> find(HttpServletRequest request) {
        return Sessions.find(request, KEY, String.class);
    }

    /**
     * Returns whether the given URL stays within the application with the given context path. A browser drops control characters and reads a backslash as a
     * slash, so a URL with a control character, or which starts with {@code //} or {@code /\} once those are applied, would lead to another host. It also
     * resolves {@code .} and {@code ..} segments, which may lead to another application on this host.
     */
    static boolean isWithinApplication(String url, String contextPath) {
        if (!url.startsWith(contextPath + ROOT) || url.chars().anyMatch(c -> c < SPACE || c == DELETE) || hasDotSegment(url)) {
            return false;
        }

        var second = url.length() > 1 ? url.charAt(1) : SPACE;
        return second != '/' && second != '\\';
    }

    /**
     * Returns the remembered URL when it is within this application, and forgets it, see {@link #isWithinApplication(String, String)}.
     *
     * @param request The current request.
     * @return The remembered URL, if any.
     */
    public static Optional<String> consume(HttpServletRequest request) {
        var url = find(request);
        Sessions.remove(request, KEY);
        return url.filter(found -> isWithinApplication(found, request.getContextPath()));
    }

    /**
     * Returns the URL to continue to after login, and forgets it: the page which needed login, else the configured landing page.
     *
     * @param request The request.
     * @return The URL to continue to after login.
     */
    public static String consumeContinueURL(HttpServletRequest request) {
        return consume(request).orElseGet(() -> SecuritySettings.urlOf(request, SecuritySettings::getLandingPage));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the path and query string of the given {@code Referer}; {@link #consume(HttpServletRequest)} checks that it is within the application. A
     * {@code Referer} with only {@code /} as path, which a {@code Referrer-Policy} of {@code origin} gives, is ignored: it does not tell the page.
     */
    static Optional<String> refererPath(String referer) {
        if (referer == null) {
            return Optional.empty();
        }

        try {
            var uri = new URI(referer);
            var path = uri.getRawPath();
            var query = uri.getRawQuery();
            return path == null || path.isEmpty() || (ROOT.equals(path) && query == null)
                ? Optional.empty()
                : Optional.of(query == null ? path : path + "?" + query);
        }
        catch (URISyntaxException e) {
            logger.log(FINE, "Ignoring an unparseable Referer.", e);
            return Optional.empty();
        }
    }

    /**
     * Returns whether the path of the given URL has a {@code .} or {@code ..} segment, also when percent-encoded, separated by a backslash, or followed by
     * {@code ;} parameters. A browser or the server resolves it, which may lead out of the application. A malformed percent-encoding counts as one.
     */
    private static boolean hasDotSegment(String url) {
        var path = pathOf(url);

        try {
            path = URLDecoder.decode(path, UTF_8);
        }
        catch (IllegalArgumentException e) {
            return true;
        }

        return Arrays.stream(SEGMENT_SEPARATOR.split(path)).map(SavedRequest::withoutParameters)
            .anyMatch(segment -> DOT.equals(segment) || DOT_DOT.equals(segment));
    }

    private static String withoutParameters(String segment) {
        var parameters = segment.indexOf(';');
        return parameters < 0 ? segment : segment.substring(0, parameters);
    }

    /**
     * Returns the decoded path of the given request, relative to the context root.
     */
    static String pathOf(HttpServletRequest request) {
        return request.getServletPath() + Objects.toString(request.getPathInfo(), "");
    }

    /**
     * Returns the decoded path of the URL of the given request, relative to the context root, without {@code ;} parameters. It differs from
     * {@link #pathOf(HttpServletRequest)} when the server serves a folder by its welcome file.
     *
     * @return The decoded path, or empty when the URL is not within the context path as is, or has a malformed percent-encoding.
     */
    static Optional<String> requestedPathOf(HttpServletRequest request) {
        var url = request.getRequestURI();
        var contextPath = request.getContextPath();

        if (!url.startsWith(contextPath)) {
            return Optional.empty();
        }

        try {
            var path = PATH_PARAMETERS.matcher(url.substring(contextPath.length())).replaceAll("");
            return Optional.of(URLDecoder.decode(path.replace(PLUS, ENCODED_PLUS), UTF_8));
        }
        catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    /**
     * Returns the given URL without its query string.
     */
    static String pathOf(String url) {
        var query = url.indexOf('?');
        return query < 0 ? url : url.substring(0, query);
    }

}
