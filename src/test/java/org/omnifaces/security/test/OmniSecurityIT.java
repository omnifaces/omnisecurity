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
import static org.junit.jupiter.api.Assertions.assertThrows;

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
import java.util.LinkedHashMap;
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
import org.omnifaces.security.test.app.User;

/**
 * Base class of the integration tests. Each test class deploys its own WAR with the OmniSecurity JAR in {@code WEB-INF/lib}, and drives it over HTTP with a
 * fresh cookie jar per test, following no redirects, so each hop can be asserted.
 */
@ExtendWith(ArquillianExtension.class)
@TestInstance(Lifecycle.PER_CLASS)
public abstract class OmniSecurityIT {

    protected static final String ACCEPT = "Accept";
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

    @BeforeEach
    public void newBrowser() {
        cookies = new CookieManager();
        client = HttpClient.newBuilder().version(Version.HTTP_1_1).cookieHandler(cookies).followRedirects(NEVER).build();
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
        return send(
            withHeaders(HttpRequest.newBuilder(resolve(path)).header(ACCEPT, BROWSER_ACCEPT), headers)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(encode(fields))).build()
        );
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
        var parameters = formParameters(page, fields, buttonId);
        var source = parameters.keySet().stream().filter(name -> name.endsWith(SEPARATOR + buttonId)).findFirst().orElseThrow();
        parameters.put("jakarta.faces.partial.ajax", "true");
        parameters.put("jakarta.faces.source", source);
        var formId = source.substring(0, source.length() - SEPARATOR.length() - buttonId.length());
        parameters.put("jakarta.faces.partial.execute", formId);
        parameters.put("jakarta.faces.partial.render", render);
        parameters.put("jakarta.faces.behavior.event", "action");
        parameters.put("jakarta.faces.partial.event", "click");
        return post(page, parameters, "Faces-Request", "partial/ajax");
    }

    private Map<String, String> formParameters(String page, Map<String, String> fields, String buttonId) {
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

    private URI resolve(String path) {
        return URI.create(baseURL.toString()).resolve(path.startsWith("/") ? path.substring(1) : path);
    }

    private HttpResponse<String> send(HttpRequest request) {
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

    private static HttpRequest.Builder withHeaders(HttpRequest.Builder builder, String... headers) {
        return headers.length == 0 ? builder : builder.headers(headers);
    }

    private static String encode(Map<String, String> fields) {
        return fields.entrySet().stream()
            .map(field -> URLEncoder.encode(field.getKey(), StandardCharsets.UTF_8) + "=" + URLEncoder.encode(field.getValue(), StandardCharsets.UTF_8))
            .collect(Collectors.joining("&"));
    }

}
