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
package org.omnifaces.security.test.magiclink;

import java.net.URI;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import jakarta.enterprise.context.ApplicationScoped;

import org.omnifaces.security.SecurityLoginChange;
import org.omnifaces.security.SecurityMailer;
import org.omnifaces.security.test.app.User;

/**
 * Keeps the last magic link per email, as a mailbox would get it. It fails for {@link TestUsers#CAROL}, and waits for {@link #release()} before it mails
 * {@link TestUsers#DAVE}.
 */
@ApplicationScoped
public class TestMailer implements SecurityMailer<User> {

    private static final Duration MAX_WAIT = Duration.ofSeconds(30);

    private final Map<String, URI> links = new ConcurrentHashMap<>();
    private final CountDownLatch release = new CountDownLatch(1);

    @Override
    public void sendEmailVerification(User user, URI link) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void sendPasswordReset(User user, URI link) {
        throw new UnsupportedOperationException();
    }

    @Override
    public void sendLoginChangeNotice(User user, SecurityLoginChange change) {
        // Not under test here.
    }

    @Override
    public void sendMagicLink(User user, URI link) {
        if (TestUsers.CAROL.equals(user.getEmail())) {
            throw new IllegalStateException("Mail server is down.");
        }

        if (TestUsers.DAVE.equals(user.getEmail())) {
            await();
        }

        links.put(user.getEmail(), link);
    }

    /**
     * Lets the mail to {@link TestUsers#DAVE} go.
     */
    public void release() {
        release.countDown();
    }

    private void await() {
        try {
            release.await(MAX_WAIT.toMillis(), TimeUnit.MILLISECONDS);
        }
        catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    /**
     * Returns and forgets the last magic link mailed to the given email.
     */
    public URI take(String email) {
        return links.remove(email);
    }

}
