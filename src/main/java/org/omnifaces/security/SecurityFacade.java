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
package org.omnifaces.security;

import java.io.IOException;

import jakarta.annotation.PostConstruct;
import jakarta.enterprise.context.RequestScoped;
import jakarta.faces.application.FacesMessage;
import jakarta.faces.context.FacesContext;
import jakarta.inject.Inject;
import jakarta.inject.Named;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.omnifaces.security.internal.SecuritySettings;

/**
 * The {@code security} bean, for Faces pages, e.g.:
 *
 * <pre>
 * &lt;h:commandButton value="Login" action="#{security.login(loginForm.email, loginForm.password)}" /&gt;
 * &lt;h:commandButton value="Logout" action="#{security.logout}" /&gt;
 * Hello, #{security.user.email}
 * </pre>
 *
 * It delegates to {@link SecurityAuthenticator}. Without Faces, this bean does not exist.
 */
@Named("security")
@RequestScoped
public class SecurityFacade {

    @Inject
    private SecurityAuthenticator authenticator;

    private SecurityUser user;

    /**
     * Creates the bean. CDI creates it: inject it rather than create it.
     */
    public SecurityFacade() {
    }

    @PostConstruct
    void init() {
        user = authenticator.getUser(getRequest()).orElse(null);
    }

    /**
     * Logs in by email and password. On success, it redirects to the page which needed login, else to the configured {@link SecurityConfig#landingPage()}. On
     * failure, it adds the configured {@link SecurityConfig#loginFailedMessage()} as a global error message. When a mechanism of the application wrote the
     * response already, it completes the Faces response.
     *
     * @param email The email.
     * @param password The password as the user typed it.
     * @param rememberMe Whether the login lasts beyond the session, for {@link SecurityConfig#rememberMeMaxAge()}.
     * @throws IOException When the redirect fails.
     * @throws IllegalStateException When remember me is asked, and the application has no {@link SecurityTokenStore}.
     */
    public void login(String email, String password, boolean rememberMe) throws IOException {
        if (!authenticator.loginAndContinue(getRequest(), getResponse(), email, password, rememberMe)) {
            addLoginFailedMessage();
        }
    }

    /**
     * Logs in by email and password, without remember me: {@link #login(String, String, boolean)} with {@code false}.
     *
     * @param email The email.
     * @param password The password as the user typed it.
     * @throws IOException When the redirect fails.
     */
    public void login(String email, String password) throws IOException {
        login(email, password, false);
    }

    /**
     * Returns the user who was logged in when this bean was first used in this request.
     *
     * @return The logged-in user, or {@code null} when not logged in.
     */
    public SecurityUser getUser() {
        return user;
    }

    /**
     * Logs out, invalidates the session, and redirects to the configured {@link SecurityConfig#logoutPage()}.
     *
     * @throws IOException When the redirect fails.
     */
    public void logout() throws IOException {
        authenticator.logoutAndContinue(getRequest(), getResponse());
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static HttpServletRequest getRequest() {
        return (HttpServletRequest) FacesContext.getCurrentInstance().getExternalContext().getRequest();
    }

    private static HttpServletResponse getResponse() {
        return (HttpServletResponse) FacesContext.getCurrentInstance().getExternalContext().getResponse();
    }

    private static void addLoginFailedMessage() {
        FacesContext.getCurrentInstance().addMessage(
            null, new FacesMessage(FacesMessage.SEVERITY_ERROR, SecuritySettings.of(getRequest().getServletContext()).getLoginFailedMessage(), null)
        );
    }

}
