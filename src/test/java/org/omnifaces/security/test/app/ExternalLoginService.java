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

import java.util.List;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.transaction.Transactional;

import org.omnifaces.security.SecurityExternalLoginStore;
import org.omnifaces.security.SecurityOAuthUser;

@ApplicationScoped
@Transactional
public class ExternalLoginService implements SecurityExternalLoginStore<User> {

    /** The start of an email whose user may not sign up by a provider. */
    public static final String NO_SIGN_UP = "nosignup";

    @PersistenceContext
    private EntityManager entityManager;

    @Inject
    private UserService userService;

    @Override
    public Optional<User> findByExternalLogin(String provider, String subject) {
        return entityManager.createQuery("SELECT l.user FROM ExternalLogin l WHERE l.provider = :provider AND l.subject = :subject", User.class)
            .setParameter("provider", provider)
            .setParameter("subject", subject)
            .getResultStream()
            .findFirst();
    }

    @Override
    public void linkExternalLogin(User user, String provider, String subject) {
        entityManager.persist(new ExternalLogin(entityManager.getReference(User.class, user.getId()), provider, subject));
    }

    @Override
    public List<String> findProviders(User user) {
        return entityManager.createQuery("SELECT DISTINCT l.provider FROM ExternalLogin l WHERE l.user.id = :userId ORDER BY l.provider", String.class)
            .setParameter("userId", user.getId())
            .getResultList();
    }

    @Override
    public void unlinkExternalLogin(User user, String provider) {
        entityManager.createQuery("DELETE FROM ExternalLogin l WHERE l.user.id = :userId AND l.provider = :provider")
            .setParameter("userId", user.getId())
            .setParameter("provider", provider)
            .executeUpdate();
    }

    @Override
    public Optional<User> createUser(String provider, SecurityOAuthUser login) {
        if (login.email().startsWith(NO_SIGN_UP)) {
            return Optional.empty();
        }

        var user = userService.create(login.email(), login.emailVerified(), null);
        entityManager.persist(new ExternalLogin(user, provider, login.subject()));
        return Optional.of(user);
    }

}
