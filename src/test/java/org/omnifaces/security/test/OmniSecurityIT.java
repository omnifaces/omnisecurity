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
package org.omnifaces.security.test;

import static java.net.http.HttpClient.Redirect.NEVER;
import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.CookieManager;
import java.net.HttpCookie;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpClient.Version;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeFormatterBuilder;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import org.jboss.arquillian.container.test.api.Deployer;
import org.jboss.arquillian.junit5.ArquillianExtension;
import org.jboss.arquillian.test.api.ArquillianResource;
import org.jboss.shrinkwrap.api.GenericArchive;
import org.jboss.shrinkwrap.api.ShrinkWrap;
import org.jboss.shrinkwrap.api.asset.StringAsset;
import org.jboss.shrinkwrap.api.importer.ExplodedImporter;
import org.jboss.shrinkwrap.api.spec.JavaArchive;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestInstance.Lifecycle;
import org.junit.jupiter.api.extension.ExtendWith;
import org.omnifaces.security.test.app.MessagePrinter;
import org.omnifaces.security.test.app.User;

/**
 * Base class of the integration tests. Each test class deploys its own WAR with the OmniSecurity JAR in {@code WEB-INF/lib}, and drives it over HTTP with a
 * fresh cookie jar per test, following no redirects, so each hop can be asserted.
 */
@ExtendWith(ArquillianExtension.class)
@TestInstance(Lifecycle.PER_CLASS)
public abstract class OmniSecurityIT {

    /** The value which turns a rate limit of {@code @SecurityConfig} off, for a test which makes more attempts than the default limits let through. */
    public static final String NO_RATE_LIMIT = "0";
    public static final String TOTP_SECRET_KEY = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    protected static final String ACCEPT = "Accept";
    protected static final String SESSION_COOKIE = "JSESSIONID";
    protected static final String REMEMBER_ME_COOKIE = "JREMEMBERMEID";
    protected static final String TOKEN_PARAMETER = "token=";
    protected static final String MAILBOX = "mailbox?email=";
    private static final Duration MAIL_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration MAIL_POLL = Duration.ofMillis(100);
    private static final Duration NO_MAIL_WAIT = Duration.ofSeconds(1);
    private static final String LIBERTY_SSO_COOKIE = "LtpaToken2";
    private static final String SET_COOKIE = "Set-Cookie";
    private static final Pattern MAX_AGE = Pattern.compile("max-age=(-?\\d+)");
    private static final Pattern EXPIRES = Pattern.compile("expires=([^;]+)");
    private static final Pattern DASHED_DATE = Pattern.compile("(\\d+)-(\\w+)-(\\d+)");
    private static final DateTimeFormatter EXPIRES_FORMAT = new DateTimeFormatterBuilder().parseCaseInsensitive().appendPattern("EEE, d MMM yyyy HH:mm:ss zzz")
        .toFormatter(Locale.ROOT);
    private static final String BROWSER_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

    private static final String DATABASE_URL = "jdbc:h2:mem:omnisecurity";
    private static final String WEB_XML = "web.xml";
    private static final String WEB_INF = "WEB-INF/";
    private static final File TEST_CLASSES = testClasses();
    private static final Pattern HIDDEN_INPUT = Pattern.compile("<input[^>]*type=\"hidden\"[^>]*>");
    private static final Pattern NAME = Pattern.compile("name=\"([^\"]*)\"");
    private static final Pattern VALUE = Pattern.compile("value=\"([^\"]*)\"");
    private static final Pattern FORM_ID = Pattern.compile("<form id=\"([^\"]+)\"");
    private static final String SEPARATOR = ":";

    @ArquillianResource
    protected URL baseURL;

    private CookieManager cookies;
    private HttpClient client;

    /**
     * A browser: its cookies, and its client which sends them.
     */
    protected record Browser(CookieManager cookies, HttpClient client) {
    }

    @BeforeEach
    public void newBrowser() {
        cookies = new CookieManager();
        client = HttpClient.newBuilder().version(Version.HTTP_1_1).cookieHandler(cookies).followRedirects(NEVER).build();
    }

    /**
     * Returns the current browser, so that a test can switch back to it after {@link #newBrowser()}.
     */
    protected Browser browser() {
        return new Browser(cookies, client);
    }

    /**
     * Switches to the given browser.
     */
    protected void switchTo(Browser browser) {
        cookies = browser.cookies();
        client = browser.client();
    }

    /**
     * Returns a WAR with the OmniSecurity JAR, and the classes and web resources of the package of the given test class.
     */
    public static WebArchive createWebArchive(Class<?> testClass) {
        return createWebArchive(testClass, testClass.getSimpleName());
    }

    /**
     * Returns {@link #createWebArchive(Class)} with the given name, e.g. for a control deployment next to the deployment under test.
     */
    public static WebArchive createWebArchive(Class<?> testClass, String name) {
        var archive = ShrinkWrap.create(WebArchive.class, name + ".war")
            .addAsLibrary(ShrinkWrap.createFromZipFile(JavaArchive.class, new File(System.getProperty("omnisecurity.jar"))));
        return addPackage(archive, testClass.getPackage());
    }

    /**
     * Asserts that the given deployment fails, and that the given control deployment, which differs only in what should fail, deploys. Not every server passes
     * the cause of a failed deployment to the client, so the control proves that the deployment fails for that cause.
     */
    public static void assertDeploymentFails(Deployer deployer, String deployment, String control) {
        assertThrows(Exception.class, () -> deployer.deploy(deployment));
        deployer.deploy(control);
        deployer.undeploy(control);
    }

    /**
     * Returns {@link #createWebArchive(Class)} with the test app: the user entity and user store of {@code org.omnifaces.security.test.app}, on an in-memory H2
     * database which the WAR brings itself, so each server runs the same database. Each test class gets its own database.
     */
    protected static WebArchive createWebArchiveWithApp(Class<? extends OmniSecurityIT> testClass) {
        var archive = addPackage(createWebArchive(testClass), User.class.getPackage()).addAsLibrary(new File(System.getProperty("h2.jar")));
        return replaceInWebXml(archive, DATABASE_URL, DATABASE_URL + "-" + testClass.getSimpleName());
    }

    /**
     * Adds the OmniFaces JAR to the given archive.
     */
    protected static WebArchive addOmniFaces(WebArchive archive) {
        return archive.addAsLibrary(new File(System.getProperty("omnifaces.jar")));
    }

    /**
     * Replaces the given text in the {@code web.xml} of the given archive.
     *
     * @throws IllegalStateException When the archive has no {@code web.xml}, or its {@code web.xml} has no such text.
     */
    public static WebArchive replaceInWebXml(WebArchive archive, String target, String replacement) {
        var path = WEB_INF + WEB_XML;

        var node = archive.get(path);

        if (node == null) {
            throw new IllegalStateException(archive.getName() + " has no " + path);
        }

        try (var input = node.getAsset().openStream()) {
            var webXml = new String(input.readAllBytes(), StandardCharsets.UTF_8);

            if (!webXml.contains(target)) {
                throw new IllegalStateException(path + " of " + archive.getName() + " has no " + target);
            }

            archive.delete(path);
            return archive.addAsWebInfResource(new StringAsset(webXml.replace(target, replacement)), WEB_XML);
        }
        catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /**
     * Returns the response to a GET request as a browser without {@code Sec-Fetch-*} headers navigates: with {@code Accept: text/html}.
     */
    protected HttpResponse<String> get(String path) {
        return get(path, new String[0]);
    }

    /**
     * Returns the response to a GET request as a browser without {@code Sec-Fetch-*} headers navigates, with the given headers, as alternating names and
     * values.
     */
    protected HttpResponse<String> get(String path, String... headers) {
        return send(withHeaders(HttpRequest.newBuilder(resolve(path)).header(ACCEPT, BROWSER_ACCEPT), headers).GET().build());
    }

    /**
     * Returns the response to a GET request with only the given headers, as alternating names and values, as a script or a non-browser client sends it.
     */
    protected HttpResponse<String> fetch(String path, String... headers) {
        return send(withHeaders(HttpRequest.newBuilder(resolve(path)), headers).GET().build());
    }

    /**
     * Returns the response to a POST request as a browser without {@code Sec-Fetch-*} headers submits a form: with {@code Accept: text/html}.
     */
    protected HttpResponse<String> post(String path, Map<String, String> fields, String... headers) {
        return send(formRequest(path, fields, headers));
    }

    /**
     * Posts as {@link #post(String, Map, String...)} does to a servlet with a {@link MessagePrinter}, and returns the outcome followed by the message.
     */
    protected String postForMessage(String path, Map<String, String> fields) {
        var allFields = new HashMap<>(fields);
        allFields.put(MessagePrinter.PARAMETER, "");
        return post(path, allFields).body();
    }

    private HttpRequest formRequest(String path, Map<String, String> fields, String... headers) {
        return withHeaders(HttpRequest.newBuilder(resolve(path)).header(ACCEPT, BROWSER_ACCEPT), headers)
            .header("Content-Type", "application/x-www-form-urlencoded")
            .POST(HttpRequest.BodyPublishers.ofString(encode(fields))).build();
    }

    /**
     * Submits the only Faces form on the given page by the given button, as a browser without JavaScript would: with all hidden inputs of the page, such as the
     * view state. The given field and button ids are relative to the form: they get the id of the form as prefix.
     */
    protected HttpResponse<String> submit(String page, Map<String, String> fields, String buttonId) {
        return post(page, formParameters(page, fields, buttonId));
    }

    /**
     * Submits the form on the given page by ajax, as {@code <f:ajax execute="@form">} on the given button would, and renders the given client ID, e.g.
     * {@code @none}.
     */
    protected HttpResponse<String> submitAjax(String page, Map<String, String> fields, String buttonId, String render) {
        return postAjax(page, ajaxParameters(page, fields, buttonId, render));
    }

    /**
     * Returns the response to a Faces ajax request with the given parameters, see {@link #ajaxParameters(String, Map, String, String)}.
     */
    protected HttpResponse<String> postAjax(String page, Map<String, String> parameters) {
        return post(page, parameters, "Faces-Request", "partial/ajax");
    }

    /**
     * Returns the parameters which submit the form on the given page by ajax, as {@link #submitAjax(String, Map, String, String)} does, so that a test can do
     * something between showing the page and clicking the button.
     */
    protected Map<String, String> ajaxParameters(String page, Map<String, String> fields, String buttonId, String render) {
        var parameters = formParameters(page, fields, buttonId);
        var source = parameters.keySet().stream().filter(name -> name.endsWith(SEPARATOR + buttonId)).findFirst().orElseThrow();
        parameters.put("jakarta.faces.partial.ajax", "true");
        parameters.put("jakarta.faces.source", source);
        var formId = source.substring(0, source.length() - SEPARATOR.length() - buttonId.length());
        parameters.put("jakarta.faces.partial.execute", formId);
        parameters.put("jakarta.faces.partial.render", render);
        parameters.put("jakarta.faces.behavior.event", "action");
        parameters.put("jakarta.faces.partial.event", "click");
        return parameters;
    }

    /**
     * Returns the parameters which submit the form on the given page by the button with the given ID, with the given fields.
     */
    protected Map<String, String> formParameters(String page, Map<String, String> fields, String buttonId) {
        var parameters = new LinkedHashMap<String, String>();
        var body = get(page).body();
        var formId = FORM_ID.matcher(body);

        if (!formId.find()) {
            throw new AssertionError("No form on " + page);
        }

        var prefix = formId.group(1) + SEPARATOR;
        var hiddenInputs = HIDDEN_INPUT.matcher(body);

        while (hiddenInputs.find()) {
            var name = NAME.matcher(hiddenInputs.group());
            var value = VALUE.matcher(hiddenInputs.group());

            if (name.find()) {
                parameters.put(name.group(1), value.find() ? value.group(1).replace("&#58;", ":").replace("&amp;", "&") : "");
            }
        }

        fields.forEach((name, value) -> parameters.put(prefix + name, value));
        parameters.put(prefix + buttonId, buttonId);
        return parameters;
    }

    /**
     * Returns the path and query string of the {@code Location} header of the given response, with the path relative to the context root.
     */
    protected String redirectPath(HttpResponse<String> response) {
        var location = response.headers().firstValue("Location").orElseThrow(() -> new AssertionError("No redirect: " + response.statusCode()));
        var contextPath = baseURL.getPath();
        var uri = URI.create(baseURL.toString()).resolve(location);
        var path = uri.getRawPath().startsWith(contextPath) ? uri.getRawPath().substring(contextPath.length() - 1) : uri.getRawPath();
        return uri.getRawQuery() == null ? path : path + "?" + uri.getRawQuery();
    }

    /**
     * Returns the values of the cookies this browser holds, by name.
     */
    protected Map<String, String> cookies() {
        return cookies.getCookieStore().getCookies().stream().collect(Collectors.toMap(HttpCookie::getName, HttpCookie::getValue, (a, b) -> b));
    }

    /**
     * Forgets the login of the session, as a browser does when the session expires: the session cookie, and the single sign-on cookie of Liberty, which logs in
     * as well.
     */
    protected void expireSession() {
        removeCookie(SESSION_COOKIE);
        removeCookie(LIBERTY_SSO_COOKIE);
    }

    /**
     * Forgets the cookie with the given name, as a browser does when it expires.
     */
    protected void removeCookie(String name) {
        var store = cookies.getCookieStore();
        store.getCookies().stream().filter(cookie -> cookie.getName().equals(name)).toList().forEach(cookie -> store.remove(null, cookie));
    }

    /**
     * Gives this browser a cookie with the given name and value for the application.
     */
    protected void addCookie(String name, String value) {
        var cookie = new HttpCookie(name, value);
        cookie.setPath(baseURL.getPath().replaceAll("/$", ""));
        cookie.setVersion(0);
        cookies.getCookieStore().add(URI.create(baseURL.toString()), cookie);
    }

    private URI resolve(String path) {
        return URI.create(baseURL.toString()).resolve(path.startsWith("/") ? path.substring(1) : path);
    }

    private HttpResponse<String> send(HttpRequest request) {
        return send(client, request);
    }

    /**
     * Returns the body of the response to a POST request by the given browser, whichever is the current one, e.g. to send requests of several browsers at the
     * same time.
     */
    protected String postBy(Browser browser, String path, Map<String, String> fields) {
        return send(browser.client(), formRequest(path, fields)).body();
    }

    private static HttpResponse<String> send(HttpClient client, HttpRequest request) {
        try {
            return client.send(request, BodyHandlers.ofString());
        }
        catch (IOException e) {
            throw new IllegalStateException(e);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Adds the classes of the given package, and its web resources: the folder of {@code src/test/resources} named after the last part of the package, in the
     * layout of the WAR.
     */
    protected static WebArchive addPackage(WebArchive archive, Package testPackage) {
        var name = testPackage.getName();
        var folder = new File(TEST_CLASSES, name.substring(name.lastIndexOf('.') + 1));
        archive.addPackage(testPackage);
        return folder.isDirectory() ? archive.merge(ShrinkWrap.create(ExplodedImporter.class).importDirectory(folder).as(GenericArchive.class)) : archive;
    }

    private static File testClasses() {
        try {
            return new File(OmniSecurityIT.class.getProtectionDomain().getCodeSource().getLocation().toURI());
        }
        catch (URISyntaxException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Returns the link of the first mail for the given email, by the servlet {@code mailbox} of the test package, which must print and forget the last link
     * mailed to the request parameter {@code email}, or nothing.
     *
     * @throws AssertionError When no mail arrives within 10 seconds.
     */
    protected String awaitMail(String email) {
        var link = pollMail(email, MAIL_TIMEOUT);

        if (link.isEmpty()) {
            throw new AssertionError("No mail for " + email + " within " + MAIL_TIMEOUT);
        }

        return link;
    }

    /**
     * Returns the link of a mail for the given email which arrives within a second, or empty when none arrives, see {@link #awaitMail(String)}.
     */
    protected String awaitNoMail(String email) {
        return pollMail(email, NO_MAIL_WAIT);
    }

    /**
     * Returns the notices of a changed login which are mailed to the given email since the last call, once there is one, by the servlet {@code notices} of the
     * test app.
     */
    protected String awaitNotices(String email) {
        return poll("notices?email=" + email, MAIL_TIMEOUT);
    }

    private String pollMail(String email, Duration duration) {
        return poll(MAILBOX + email, duration);
    }

    private String poll(String path, Duration duration) {
        var deadline = System.nanoTime() + duration.toNanos();

        while (System.nanoTime() < deadline) {
            var body = get(path).body();

            if (!body.isEmpty()) {
                return body;
            }

            pause(MAIL_POLL);
        }

        return "";
    }

    /**
     * Returns the token of the given link, whose query must be only the token parameter {@code token}.
     */
    protected static String tokenOf(String link) {
        var query = URI.create(link).getRawQuery();
        assertTrue(query.startsWith(TOKEN_PARAMETER), link);
        return query.substring(TOKEN_PARAMETER.length());
    }

    /**
     * Asserts that the given response to a Faces ajax request updates the component with the given client ID, and returns the new markup of that component.
     */
    protected static String updateOf(HttpResponse<String> response, String clientId) {
        var start = "<update id=\"" + clientId + "\"><![CDATA[";
        var body = response.body();
        var index = body.indexOf(start);
        assertTrue(index >= 0, () -> "No update of " + clientId + ": " + body);
        return body.substring(index + start.length(), body.indexOf("]]>", index));
    }

    /**
     * Asserts that the given response to a Faces ajax request redirects to the given path, relative to the context root.
     */
    protected void assertPartialRedirect(HttpResponse<String> response, String path) {
        assertEquals(200, response.statusCode());
        assertTrue(response.body().contains("<redirect url=\"" + baseURL.getPath() + path.substring(1) + "\""), response.body());
    }

    private static void pause(Duration duration) {
        try {
            Thread.sleep(duration.toMillis());
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }

    /**
     * Asserts that the given response of a page which opens a magic link keeps the token out of {@code Referer}, and forbids framing.
     */
    protected static void assertMagicLinkHeaders(HttpResponse<String> response) {
        var headers = response.headers();
        assertEquals("strict-origin", headers.firstValue("Referrer-Policy").orElse(null), headers.map()::toString);
        assertEquals("frame-ancestors 'none'", headers.firstValue("Content-Security-Policy").orElse(null), headers.map()::toString);
        assertEquals("DENY", headers.firstValue("X-Frame-Options").orElse(null), headers.map()::toString);
        assertTrue(
            headers.allValues("Cache-Control").stream().flatMap(value -> Arrays.stream(value.split(","))).map(String::strip).anyMatch("no-store"::equals),
            headers.map()::toString
        );
    }

    /**
     * Returns the Base64 of the SHA-256 of the given token, as OmniSecurity stores it.
     */
    protected static String sha256(String token) {
        try {
            return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(token.getBytes(US_ASCII)));
        }
        catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /**
     * Returns the lowercased {@code Set-Cookie} header of the cookie with the given name which takes effect: the last one, as a browser applies them in order.
     */
    protected static String setCookie(HttpResponse<String> response, String name) {
        return response.headers().allValues(SET_COOKIE).stream().filter(header -> header.startsWith(name + "=")).reduce((first, second) -> second)
            .orElseThrow(() -> new AssertionError("No " + name + ": " + response.headers().map())).toLowerCase(Locale.ROOT);
    }

    /**
     * Returns whether the given response sets the cookie with the given name.
     */
    protected static boolean setsCookie(HttpResponse<String> response, String name) {
        return response.headers().allValues(SET_COOKIE).stream().anyMatch(header -> header.startsWith(name + "="));
    }

    /**
     * Returns the max age of the given lowercased {@code Set-Cookie} header, by {@code Max-Age}, else by {@code Expires}: servers differ in which they write.
     */
    protected static long maxAgeSeconds(String setCookie) {
        var maxAge = MAX_AGE.matcher(setCookie);

        if (maxAge.find()) {
            return Long.parseLong(maxAge.group(1));
        }

        var expires = EXPIRES.matcher(setCookie);

        if (!expires.find()) {
            throw new AssertionError("No Max-Age and no Expires: " + setCookie);
        }

        var date = ZonedDateTime.parse(DASHED_DATE.matcher(expires.group(1)).replaceAll("$1 $2 $3"), EXPIRES_FORMAT);
        return Duration.between(Instant.now(), date).toSeconds();
    }

    /**
     * Asserts that the given response removes the cookie with the given name.
     */
    protected static void assertRemovesCookie(HttpResponse<String> response, String name) {
        var setCookie = setCookie(response, name);
        assertTrue(maxAgeSeconds(setCookie) <= 0, setCookie);
    }

    private static HttpRequest.Builder withHeaders(HttpRequest.Builder builder, String... headers) {
        return headers.length == 0 ? builder : builder.headers(headers);
    }

    private static String encode(Map<String, String> fields) {
        return fields.entrySet().stream()
            .map(field -> URLEncoder.encode(field.getKey(), StandardCharsets.UTF_8) + "=" + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
            .collect(Collectors.joining("&"));
    }

}
