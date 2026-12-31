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
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.persistence.Query;
import jakarta.transaction.Transactional;

import org.omnifaces.security.SecurityUserStore;

@ApplicationScoped
@Transactional
public class UserService implements SecurityUserStore<User> {

    public static final String DEFAULT_GROUP = "USER";

    @PersistenceContext
    private EntityManager entityManager;

    public User create(String email, String passwordHash, String... groups) {
        return create(email, true, passwordHash, groups);
    }

    public User create(String email, boolean emailVerified, String passwordHash, String... groups) {
        var user = new User(email);
        user.setEmailVerified(emailVerified);
        user.getCallerGroups().add(DEFAULT_GROUP);
        user.getCallerGroups().addAll(List.of(groups));
        user.setPasswordHash(passwordHash);
        entityManager.persist(user);
        return user;
    }

    @Override
    public Optional<User> findByCallerUniqueId(String callerUniqueId) {
        return entityManager.createQuery("SELECT u FROM User u WHERE u.callerUniqueId = :callerUniqueId", User.class)
            .setParameter("callerUniqueId", callerUniqueId)
            .getResultStream()
            .findFirst();
    }

    @Override
    public Optional<User> findByEmail(String email) {
        return entityManager.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
            .setParameter("email", email)
            .getResultStream()
            .findFirst();
    }

    @Override
    public void updatePasswordHash(User user, String passwordHash) {
        ensureCredentials(user);
        isUpdated(
            user, entityManager.createQuery("UPDATE Credentials c SET c.passwordHash = :passwordHash WHERE c.userId = :id")
                .setParameter("passwordHash", passwordHash)
                .setParameter("id", user.getId())
        );
    }

    @Override
    public boolean replacePasswordHash(User user, String currentHash, String newHash) {
        return isUpdated(
            user, entityManager.createQuery("UPDATE Credentials c SET c.passwordHash = :newHash WHERE c.userId = :id AND c.passwordHash = :currentHash")
                .setParameter("newHash", newHash)
                .setParameter("id", user.getId())
                .setParameter("currentHash", currentHash)
        );
    }

    @Override
    public boolean markEmailVerified(User user) {
        return isUpdated(
            user, entityManager.createQuery("UPDATE User u SET u.emailVerified = TRUE WHERE u.id = :id AND u.email = :email")
                .setParameter("id", user.getId())
                .setParameter("email", user.getEmail())
        );
    }

    @Override
    public boolean updateEmail(User user, String newEmail) {
        return isUpdated(
            user, entityManager.createQuery("UPDATE User u SET u.email = :newEmail, u.emailVerified = TRUE WHERE u.id = :id AND u.email = :email")
                .setParameter("newEmail", newEmail)
                .setParameter("id", user.getId())
                .setParameter("email", user.getEmail())
        );
    }

    private boolean isUpdated(User user, Query update) {
        if (update.executeUpdate() == 0) {
            return false;
        }

        entityManager.refresh(entityManager.find(User.class, user.getId()));
        return true;
    }

    private void ensureCredentials(User user) {
        entityManager.find(User.class, user.getId()).ensureCredentials();
        entityManager.flush(); // Not every provider does so before an UPDATE query.
    }

    @Override
    public boolean createTotpSecret(User user, String totpSecret, long timeStep) {
        ensureCredentials(user);
        return isUpdated(
            user,
            entityManager
                .createQuery("UPDATE Credentials c SET c.totpSecret = :totpSecret, c.totpTimeStep = :timeStep WHERE c.userId = :id AND c.totpSecret IS NULL")
                .setParameter("totpSecret", totpSecret)
                .setParameter("timeStep", timeStep)
                .setParameter("id", user.getId())
        );
    }

    @Override
    public boolean updateTotpTimeStep(User user, long timeStep) {
        return entityManager.createQuery("UPDATE Credentials c SET c.totpTimeStep = :timeStep WHERE c.userId = :id AND c.totpTimeStep < :timeStep")
            .setParameter("timeStep", timeStep)
            .setParameter("id", user.getId())
            .executeUpdate() > 0;
    }

    @Override
    public void deleteTotpSecret(User user) {
        entityManager.createQuery("UPDATE Credentials c SET c.totpSecret = NULL WHERE c.userId = :id").setParameter("id", user.getId()).executeUpdate();
    }

    @Override
    public void addLoginFailure(User user) {
        isUpdated(
            user, entityManager.createQuery("UPDATE Credentials c SET c.loginFailures = c.loginFailures + 1 WHERE c.userId = :id")
                .setParameter("id", user.getId())
        );
    }

    @Override
    public void resetLoginFailures(User user) {
        isUpdated(
            user, entityManager.createQuery("UPDATE Credentials c SET c.loginFailures = 0 WHERE c.userId = :id").setParameter("id", user.getId())
        );
    }

    public void markEmailUnverified(String email) {
        findByEmail(email).orElseThrow().setEmailVerified(false);
    }

    public void changeEmail(String email, String newEmail) {
        findByEmail(email).orElseThrow().setEmail(newEmail);
    }

    public void addGroup(String email, String group) {
        findByEmail(email).orElseThrow().getCallerGroups().add(group);
    }

    public void removeGroup(String email, String group) {
        findByEmail(email).orElseThrow().getCallerGroups().remove(group);
    }

    /**
     * Deletes the credentials of the user with the given email, and clears the shared cache, which else still has the user with them.
     */
    public void deleteCredentials(String email) {
        entityManager.createQuery("DELETE FROM Credentials c WHERE c.userId = (SELECT u.id FROM User u WHERE u.email = :email)").setParameter("email", email)
            .executeUpdate();
        entityManager.getEntityManagerFactory().getCache().evictAll();
    }

    public void delete(String email) {
        deleteUser(findByEmail(email).orElseThrow());
    }

    @Override
    public void deleteUser(User user) {
        entityManager.remove(entityManager.find(User.class, user.getId()));
    }

}
