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
import jakarta.persistence.ForeignKey;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;

import org.apache.openjpa.persistence.jdbc.ForeignKeyAction;

@Entity
@Table(name = "external_login", uniqueConstraints = @UniqueConstraint(columnNames = { "provider", "subject" }))
public class ExternalLogin {

    @Id
    @GeneratedValue
    private Long id;

    @ManyToOne(optional = false)
    @JoinColumn(
        name = "user_id", foreignKey = @ForeignKey(
            name = "fk_externallogin_user", foreignKeyDefinition = "FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE"
        )
    )
    @org.apache.openjpa.persistence.jdbc.ForeignKey(deleteAction = ForeignKeyAction.CASCADE) // OpenJPA ignores foreignKeyDefinition, the others ignore this.
    private User user;

    @Column(nullable = false, length = 32)
    private String provider;

    @Column(nullable = false, length = 255)
    private String subject;

    public ExternalLogin() {
        // Required by Jakarta Persistence.
    }

    public ExternalLogin(User user, String provider, String subject) {
        this.user = user;
        this.provider = provider;
        this.subject = subject;
    }

}
