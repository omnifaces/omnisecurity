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
package org.omnifaces.security.test.currentuser;

import java.io.IOException;
import java.util.StringJoiner;

import jakarta.enterprise.context.RequestScoped;
import jakarta.inject.Inject;
import jakarta.inject.Named;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityFacade;
import org.omnifaces.security.internal.LinkKind;
import org.omnifaces.security.internal.TokenLinks;
import org.omnifaces.security.test.app.UserService;

/**
 * Changes the login or the user after it read everything which the {@code security} bean tells about the logged-in user, so that the page shows whether the
 * bean reads it again in the same request.
 */
@Named
@RequestScoped
public class CurrentUserForm {

    @Inject
    private SecurityAuthenticator authenticator;

    @Inject
    private SecurityFacade security;

    @Inject
    private TokenLinks tokenLinks;

    @Inject
    private UserService userService;

    private String email;
    private String password;
    private String oldPasswordHash;

    public void loginVerifiedUser() {
        getState();
        authenticator.loginVerifiedUser(userService.findByEmail(email).orElseThrow(), false);
    }

    public void unverifyEmailAndLogin() throws IOException {
        getState();
        userService.markEmailUnverified(email);
        security.login(email, password);
    }

    public void logout() {
        getState();
        authenticator.logout();
    }

    public void changePassword() {
        oldPasswordHash = security.getUser().getPasswordHash();
        security.changePassword(password, password);
    }

    public void verifyEmail() throws IOException {
        var link = tokenLinks.create(LinkKind.EMAIL_VERIFICATION, security.getUser().getEmail()).orElseThrow();
        security.verifyEmail(link.getRawQuery().substring(link.getRawQuery().indexOf('=') + 1));
    }

    public boolean isPasswordHashChanged() {
        return oldPasswordHash != null && !oldPasswordHash.equals(security.getUser().getPasswordHash());
    }

    /**
     * Returns the email of the logged-in user, and the names of what is true for that user.
     */
    public String getState() {
        var user = security.getUser();

        if (user == null) {
            return security.isMfaEnabled() ? "nobody mfaEnabled" : "nobody";
        }

        var state = new StringJoiner(" ").add(user.getEmail());
        addIf(state, security.isMfaEnabled(), "mfaEnabled");
        addIf(state, security.isMfaSetupAvailable(), "mfaSetupAvailable");
        addIf(state, security.getTotpSetup() != null, "totpSetup");
        addIf(state, security.isEmailChangeAllowed(), "emailChangeAllowed");
        addIf(state, security.getLinkedProviders().contains(TestConfig.PROVIDER), "providerLinked");
        addIf(state, security.isProviderLinkable(TestConfig.PROVIDER), "providerLinkable");
        return state.toString();
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    private static void addIf(StringJoiner state, boolean condition, String name) {
        if (condition) {
            state.add(name);
        }
    }

}
