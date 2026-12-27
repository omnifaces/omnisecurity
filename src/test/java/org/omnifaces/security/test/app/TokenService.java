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
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import jakarta.transaction.Transactional;

import org.omnifaces.security.SecurityTokenStore;
import org.omnifaces.security.SecurityTokenType;

/**
 * Stores the tokens by Jakarta Persistence. The expiry is a {@link LocalDateTime} in UTC, because OpenJPA does not take an {@link Instant} as query parameter.
 */
@ApplicationScoped
@Transactional
public class TokenService implements SecurityTokenStore<User> {

    @PersistenceContext
    private EntityManager entityManager;

    @Override
    public void persist(User user, String hash, SecurityTokenType type, Instant expires) {
        persist(user, hash, type, expires, null);
    }

    @Override
    public void persist(User user, String hash, SecurityTokenType type, Instant expires, String email) {
        entityManager.persist(new LoginToken(entityManager.getReference(User.class, user.getId()), hash, type.name(), expires, email));
    }

    @Override
    public Optional<LoginToken> find(String hash, SecurityTokenType type) {
        return entityManager.createQuery("SELECT t FROM LoginToken t WHERE t.hash = :hash AND t.type = :type AND t.expires > :now", LoginToken.class)
            .setParameter("hash", hash)
            .setParameter("type", type.name())
            .setParameter("now", now())
            .getResultStream()
            .findFirst();
    }

    @Override
    public boolean update(String hash, SecurityTokenType type, Instant expires) {
        return entityManager.createQuery("UPDATE LoginToken t SET t.type = :type, t.expires = :expires WHERE t.hash = :hash AND t.type <> :type")
            .setParameter("type", type.name())
            .setParameter("expires", LocalDateTime.ofInstant(expires, ZoneOffset.UTC))
            .setParameter("hash", hash)
            .executeUpdate() > 0;
    }

    @Override
    public boolean delete(String hash) {
        return entityManager.createQuery("DELETE FROM LoginToken t WHERE t.hash = :hash").setParameter("hash", hash).executeUpdate() > 0;
    }

    @Override
    public void deleteStale(User user, SecurityTokenType type) {
        entityManager.createQuery("DELETE FROM LoginToken t WHERE t.user = :user AND (t.expires <= :now OR t.type = :type)")
            .setParameter("user", entityManager.getReference(User.class, user.getId()))
            .setParameter("now", now())
            .setParameter("type", Objects.toString(type, null))
            .executeUpdate();
    }

    @Override
    public void deleteOthers(User user, SecurityTokenType type, String hash) {
        entityManager.createQuery("DELETE FROM LoginToken t WHERE t.user = :user AND t.type = :type AND t.hash <> :hash")
            .setParameter("user", entityManager.getReference(User.class, user.getId()))
            .setParameter("type", type.name())
            .setParameter("hash", hash)
            .executeUpdate();
    }

    @Override
    @Transactional(rollbackOn = Exception.class)
    public void replace(User user, Collection<String> hashes, SecurityTokenType type, Instant expires) {
        SecurityTokenStore.super.replace(user, hashes, type, expires);
    }

    public long countUnexpired() {
        return entityManager.createQuery("SELECT COUNT(t) FROM LoginToken t WHERE t.expires > :now", Long.class).setParameter("now", now())
            .getSingleResult();
    }

    public long countAll() {
        return entityManager.createQuery("SELECT COUNT(t) FROM LoginToken t", Long.class).getSingleResult();
    }

    public List<String> findUnexpiredHashes() {
        return entityManager.createQuery("SELECT t.hash FROM LoginToken t WHERE t.expires > :now", String.class).setParameter("now", now()).getResultList();
    }

    public void expireAll() {
        entityManager.createQuery("UPDATE LoginToken t SET t.expires = :past").setParameter("past", now().minusSeconds(1)).executeUpdate();
    }

    public Instant findExpires(String hash) {
        return entityManager.createQuery("SELECT t FROM LoginToken t WHERE t.hash = :hash", LoginToken.class).setParameter("hash", hash).getSingleResult()
            .getExpires();
    }

    public void age(SecurityTokenType type, Duration age) {
        entityManager.createQuery("SELECT t FROM LoginToken t WHERE t.type = :type", LoginToken.class)
            .setParameter("type", type.name())
            .getResultList().forEach(token -> token.age(age));
    }

    private static LocalDateTime now() {
        return LocalDateTime.now(ZoneOffset.UTC);
    }

}
