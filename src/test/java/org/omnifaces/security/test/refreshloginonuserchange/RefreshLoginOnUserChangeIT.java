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
package org.omnifaces.security.test.refreshloginonuserchange;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.omnifaces.security.test.refreshloginonuserchange.AccountServlet.PASSWORD;
import static org.omnifaces.security.test.refreshloginonuserchange.AccountServlet.REFUSED;

import java.net.http.HttpResponse;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import jakarta.security.enterprise.AuthenticationStatus;

import org.jboss.arquillian.container.test.api.Deployment;
import org.jboss.shrinkwrap.api.spec.WebArchive;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.omnifaces.security.test.OmniSecurityIT;

/**
 * Every request of a logged-in session finds the user again: a change of its groups applies from the next request, and a session is logged out when its user is
 * gone, has another password hash, or has an email which is no longer verified. A password change by OmniSecurity keeps the own session logged in.
 */
public class RefreshLoginOnUserChangeIT extends OmniSecurityIT {

    private static final String WHOAMI = "whoami";
    private static final String RESOURCE = "jakarta.faces.resource/whoami";
    private static final String NOT_LOGGED_IN = "null false";
    private static final String NEW_PASSWORD = "other";
    private static final String CHANGE_PAGE = "change.xhtml";
    private static final boolean LIBERTY = "liberty".equals(System.getProperty("it.server"));
    private static final int ROUNDS = 10;
    private static final int PARALLEL_REQUESTS = 4;

    private final ExecutorService executor = Executors.newFixedThreadPool(PARALLEL_REQUESTS);

    @Deployment(testable = false)
    public static WebArchive createDeployment() {
        return createWebArchiveWithApp(RefreshLoginOnUserChangeIT.class);
    }

    @AfterAll
    void stopExecutor() {
        executor.shutdown();
    }

    @Test
    void addedGroupAppliesFromNextRequest() {
        var email = newUser();
        login(email, PASSWORD);
        assertEquals(email + " false", whoami());
        post("addadmin", Map.of("email", email));
        assertEquals(email + " true", whoami());
    }

    @Test
    void facesResourceUsesLastFoundUser() {
        var email = newUser();
        login(email, PASSWORD);
        assertEquals(email + " false", whoami());
        post("addadmin", Map.of("email", email));
        assertEquals(email + " false", get(RESOURCE).body());
        assertEquals(email + " true", whoami());
        assertEquals(email + " true", get(RESOURCE).body());
    }

    @Test
    void parallelLogoutsSucceed() {
        assertParallelRequestsAnswer("", false, email -> post("logout", Map.of()));
        assertEquals(NOT_LOGGED_IN, whoami());
    }

    @Test
    void parallelLoginsWhileLoggedInSucceed() {
        assertParallelRequestsAnswer(AuthenticationStatus.SUCCESS.name(), false, email -> post("login", Map.of("email", email, "password", PASSWORD)));
    }

    @Test
    void parallelRequestsOfSessionWhoseUserChangedAreLoggedOut() {
        assertParallelRequestsAnswer(NOT_LOGGED_IN, true, email -> get(WHOAMI));
    }

    private void assertParallelRequestsAnswer(String body, boolean changeUser, Function<String, HttpResponse<String>> request) {
        var email = newUser();

        for (var round = 0; round < ROUNDS; round++) {
            newBrowser();
            login(email, PASSWORD);

            if (changeUser) {
                post("sethash", Map.of("email", email, "password", PASSWORD));
            }

            var responses = Stream.generate(() -> CompletableFuture.supplyAsync(() -> request.apply(email), executor))
                .limit(PARALLEL_REQUESTS).toList();
            assertEquals(
                Set.of("200 " + body),
                responses.stream().map(CompletableFuture::join).filter(response -> !isFailedByLiberty(response))
                    .map(response -> response.statusCode() + " " + response.body()).collect(Collectors.toSet())
            );
        }
    }

    @Test
    void removedGroupAppliesFromNextRequest() {
        var email = newUser();
        post("addadmin", Map.of("email", email));
        login(email, PASSWORD);
        assertEquals(email + " true", whoami());
        post("removeadmin", Map.of("email", email));
        assertEquals(email + " false", whoami());
    }

    @Test
    void passwordHashChangedByApplicationLogsOutEverySession() {
        var email = newUser();
        login(email, PASSWORD);
        var first = browser();
        newBrowser();
        login(email, PASSWORD);
        post("sethash", Map.of("email", email, "password", NEW_PASSWORD));
        assertEquals(NOT_LOGGED_IN, whoami());
        switchTo(first);
        assertEquals(NOT_LOGGED_IN, whoami());
    }

    @Test
    void passwordChangeKeepsOwnSessionAndLogsOutOtherSessions() {
        var email = newUser();
        login(email, PASSWORD);
        var other = browser();
        newBrowser();
        login(email, PASSWORD);
        var sessionId = cookies().get(SESSION_COOKIE);
        assertEquals("true", post("changepassword", Map.of("current", PASSWORD, "password", NEW_PASSWORD)).body());
        assertNotEquals(sessionId, cookies().get(SESSION_COOKIE));
        assertEquals(email + " false", whoami());
        switchTo(other);
        assertEquals(NOT_LOGGED_IN, whoami());
        newBrowser();
        assertEquals("SEND_FAILURE", post("login", Map.of("email", email, "password", PASSWORD)).body());
        login(email, NEW_PASSWORD);
    }

    @Test
    void wrongCurrentPasswordChangesNothing() {
        var email = newUser();
        login(email, PASSWORD);
        var other = browser();
        newBrowser();
        login(email, PASSWORD);
        assertEquals("false", post("changepassword", Map.of("current", "wrong", "password", NEW_PASSWORD)).body());
        assertEquals(email + " false", whoami());
        switchTo(other);
        assertEquals(email + " false", whoami());
        newBrowser();
        login(email, PASSWORD);
    }

    @Test
    void passwordChangeForgetsRememberMeOfOtherDevices() {
        var email = newUser();
        assertEquals("SUCCESS", post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", "true")).body());
        var other = browser();
        newBrowser();
        login(email, PASSWORD);
        assertEquals("true", post("changepassword", Map.of("current", PASSWORD, "password", NEW_PASSWORD)).body());
        switchTo(other);
        assertEquals(NOT_LOGGED_IN, whoami());
        expireSession();
        assertEquals(NOT_LOGGED_IN, whoami());
    }

    @Test
    void sessionLoggedOutByNewPasswordHashLogsInAgainByRememberMe() {
        var email = newUser();
        assertEquals("SUCCESS", post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", "true")).body());
        var sessionId = cookies().get(SESSION_COOKIE);
        post("sethash", Map.of("email", email, "password", NEW_PASSWORD));
        assertEquals(email + " false", whoami());
        assertNotEquals(sessionId, cookies().get(SESSION_COOKIE));
        assertEquals(email + " false", whoami());
    }

    @Test
    void passwordChangeKeepsSessionAndForgetsRememberMeOfOwnDevice() {
        var email = newUser();
        assertEquals("SUCCESS", post("login", Map.of("email", email, "password", PASSWORD, "rememberMe", "true")).body());
        assertEquals("true", post("changepassword", Map.of("current", PASSWORD, "password", NEW_PASSWORD)).body());
        assertEquals(email + " false", whoami());
        expireSession();
        assertEquals(NOT_LOGGED_IN, whoami());
    }

    @Test
    void requestLogoutEndsLogin() {
        var email = newUser();
        login(email, PASSWORD);
        post("requestlogout", Map.of());
        assertEquals(NOT_LOGGED_IN, whoami());
    }

    @Test
    void passwordChangeNeedsLogin() {
        assertEquals(REFUSED, post("changepassword", Map.of("current", PASSWORD, "password", NEW_PASSWORD)).body());
    }

    @Test
    void emailWhichIsNoLongerVerifiedLogsOut() {
        var email = newUser();
        login(email, PASSWORD);
        post("unverify", Map.of("email", email));
        assertEquals(NOT_LOGGED_IN, whoami());
    }

    @Test
    void deletedUserLogsOut() {
        var email = newUser();
        login(email, PASSWORD);
        post("delete", Map.of("email", email));
        assertEquals(NOT_LOGGED_IN, whoami());
    }

    @Test
    void withoutRefreshSessionKeepsLoginOfLogin() {
        post("refresh", Map.of("on", "false"));

        try {
            var email = newUser();
            login(email, PASSWORD);
            post("addadmin", Map.of("email", email));
            post("sethash", Map.of("email", email, "password", NEW_PASSWORD));
            assertEquals(email + " false", whoami());
        }
        finally {
            post("refresh", Map.of("on", "true"));
        }
    }

    @Test
    void expressionsOfCachingSettingsApplyFromNextRequest() {
        login(newUser(), PASSWORD);
        assertEquals(Set.of(WHOAMI), notStored());

        try {
            setCaching(true, "/" + WHOAMI + "/*");
            assertEquals(Set.of(RESOURCE), notStored());
            setCaching(false, Caching.FACES_RESOURCES);
            assertEquals(Set.of(), notStored());
        }
        finally {
            setCaching(true, Caching.FACES_RESOURCES);
        }
    }

    private void setCaching(boolean prevented, String staticPath) {
        post("caching", Map.of("prevented", String.valueOf(prevented), "staticPath", staticPath));
    }

    /**
     * Returns which of the page and the resource the browser may not store.
     */
    private Set<String> notStored() {
        return Stream.of(WHOAMI, RESOURCE).filter(path -> get(path).headers().allValues("Cache-Control").toString().contains("no-store"))
            .collect(Collectors.toSet());
    }

    @Test
    void facesPasswordChangeShowsMessages() {
        var email = newUser();
        login(email, PASSWORD);
        var body = submit(CHANGE_PAGE, Map.of("currentPassword", "wrong", "newPassword", NEW_PASSWORD), "change").body();
        assertTrue(body.contains("The current password is wrong."), body);
        body = submit(CHANGE_PAGE, Map.of("currentPassword", PASSWORD, "newPassword", NEW_PASSWORD), "change").body();
        assertTrue(body.contains("Your password is changed."), body);
        assertEquals(email + " false", whoami());
    }

    @Test
    void facesPasswordChangeByAjaxShowsMessages() {
        var email = newUser();
        login(email, PASSWORD);
        var update = changeByAjax("wrong");
        assertTrue(update.contains("The current password is wrong."), update);
        update = changeByAjax(PASSWORD);
        assertTrue(update.contains("Your password is changed."), update);
        assertEquals(email + " false", whoami());
    }

    private String changeByAjax(String currentPassword) {
        var fields = Map.of("currentPassword", currentPassword, "newPassword", NEW_PASSWORD);
        return updateOf(submitAjax(CHANGE_PAGE, fields, "changeAjax", "messages"), "messages");
    }

    private String newUser() {
        var email = UUID.randomUUID() + "@example.com";
        post("create", Map.of("email", email));
        return email;
    }

    private void login(String email, String password) {
        assertEquals("SUCCESS", post("login", Map.of("email", email, "password", password)).body());
    }

    private String whoami() {
        return get(WHOAMI).body();
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether Open Liberty failed the given request before it reached OmniSecurity: the request listener of Weld fails when another request invalidates
     * the session at the same time.
     */
    private static boolean isFailedByLiberty(HttpResponse<String> response) {
        // TODO: remove once fixed in every supported version: https://github.com/OpenLiberty/open-liberty/issues/36480
        return LIBERTY && response.statusCode() == 500 && response.body().contains("invalidated session")
            && response.body().contains("WeldInitialListener.requestInitialized");
    }

}
