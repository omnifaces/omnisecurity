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

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.MapsId;
import jakarta.persistence.OneToOne;
import jakarta.persistence.Table;

/**
 * What a user logs in with, in a table of its own: a save of the user does not write it.
 */
@Entity
@Table(name = "credentials")
public class Credentials {

    @Id
    private Long userId;

    @MapsId
    @OneToOne
    @JoinColumn(name = "user_id")
    private User user;

    @Column(name = "password_hash", length = 255)
    private String passwordHash;

    @Column(name = "totp_secret", length = 255)
    private String totpSecret;

    @Column(name = "totp_time_step", nullable = false)
    private long totpTimeStep;

    @Column(name = "login_failures", nullable = false)
    private int loginFailures;

    protected Credentials() {
        // Required by Jakarta Persistence.
    }

    Credentials(User user) {
        this.user = user;
    }

    String getPasswordHash() {
        return passwordHash;
    }

    void setPasswordHash(String passwordHash) {
        this.passwordHash = passwordHash;
    }

    String getTotpSecret() {
        return totpSecret;
    }

    int getLoginFailures() {
        return loginFailures;
    }

}
