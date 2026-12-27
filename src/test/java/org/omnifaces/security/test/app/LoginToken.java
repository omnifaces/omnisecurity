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

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.ForeignKey;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;

import org.apache.openjpa.persistence.jdbc.ForeignKeyAction;
import org.omnifaces.security.SecurityToken;

@Entity
@Table(name = "login_token")
public class LoginToken implements SecurityToken<User> {

    @Id
    @GeneratedValue
    private Long id;

    @ManyToOne(optional = false)
    @JoinColumn(
        name = "user_id", foreignKey = @ForeignKey(
            name = "fk_logintoken_user", foreignKeyDefinition = "FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE"
        )
    )
    @org.apache.openjpa.persistence.jdbc.ForeignKey(deleteAction = ForeignKeyAction.CASCADE) // OpenJPA ignores foreignKeyDefinition, the others ignore this.
    private User user;

    @Column(nullable = false, unique = true, length = 44)
    private String hash;

    @Column(nullable = false, length = 32)
    private String type;

    @Column(nullable = false)
    private LocalDateTime expires;

    @Column(length = 254)
    private String email;

    public LoginToken() {
        // Required by Jakarta Persistence.
    }

    public LoginToken(User user, String hash, String type, Instant expires, String email) {
        this.user = user;
        this.hash = hash;
        this.type = type;
        this.expires = LocalDateTime.ofInstant(expires, ZoneOffset.UTC);
        this.email = email;
    }

    @Override
    public User getUser() {
        return user;
    }

    @Override
    public Instant getExpires() {
        return expires.toInstant(ZoneOffset.UTC);
    }

    @Override
    public String getEmail() {
        return email;
    }

    void age(Duration age) {
        expires = expires.minus(age);
    }

}
