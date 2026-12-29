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
package org.omnifaces.security.test.app;

import java.util.HashSet;
import java.util.Set;

import jakarta.persistence.CascadeType;
import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;

import org.omnifaces.security.SecurityUser;

@Entity
@Table(name = "users")
public class User implements SecurityUser {

    /** The group of the administrators. */
    public static final String ADMIN_GROUP = "ADMIN";

    /** The group whose users must have MFA. */
    public static final String MFA_GROUP = "MFA";

    /** The group whose users may not set up MFA at login. */
    public static final String NO_MFA_SETUP_GROUP = "NO_MFA_SETUP";

    @Id
    @GeneratedValue
    private Long id;

    @Column(name = "caller_unique_id", nullable = false, unique = true, updatable = false, length = 254)
    private String callerUniqueId;

    @Column(nullable = false, unique = true, length = 254)
    private String email;

    @Column(name = "email_verified", nullable = false)
    private boolean emailVerified;

    @OneToOne(mappedBy = "user", cascade = CascadeType.ALL)
    private Credentials credentials = new Credentials(this);

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_groups", joinColumns = @JoinColumn(name = "user_id"))
    @Column(name = "group_name", nullable = false)
    private Set<String> callerGroups = new HashSet<>();

    public User() {
        // Required by Jakarta Persistence.
    }

    public User(String email) {
        this.callerUniqueId = email;
        this.email = email;
    }

    public Long getId() {
        return id;
    }

    /**
     * Returns the email which the user was created with, so that a test can log in by an email and compare the caller with it. It stays the same when the email
     * changes.
     */
    @Override
    public String getCallerUniqueId() {
        return callerUniqueId;
    }

    @Override
    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    @Override
    public boolean isEmailVerified() {
        return emailVerified;
    }

    public void setEmailVerified(boolean emailVerified) {
        this.emailVerified = emailVerified;
    }

    @Override
    public String getPasswordHash() {
        return credentials == null ? null : credentials.getPasswordHash();
    }

    public void setPasswordHash(String passwordHash) {
        ensureCredentials();
        credentials.setPasswordHash(passwordHash);
    }

    void ensureCredentials() {
        if (credentials == null) {
            credentials = new Credentials(this);
        }
    }

    @Override
    public String getTotpSecret() {
        return credentials == null ? null : credentials.getTotpSecret();
    }

    @Override
    public int getLoginFailures() {
        return credentials == null ? 0 : credentials.getLoginFailures();
    }

    @Override
    public boolean isMfaRequired() {
        return callerGroups.contains(MFA_GROUP);
    }

    @Override
    public boolean isMfaSetupAllowedAtLogin() {
        return !callerGroups.contains(NO_MFA_SETUP_GROUP);
    }

    @Override
    public Set<String> getCallerGroups() {
        return callerGroups;
    }

    public boolean isAdmin() {
        return callerGroups.contains(ADMIN_GROUP);
    }

}
