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
package org.omnifaces.security.test.transaction;

import java.util.function.Supplier;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.event.TransactionPhase;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;

/**
 * Runs an action within a Jakarta transaction, or right after its commit.
 */
@ApplicationScoped
public class TransactionalService {

    /**
     * An action to run after the commit.
     */
    public record AfterCommit(Runnable action) {
    }

    @Inject
    private Event<AfterCommit> event;

    @Transactional
    public String within(Supplier<String> action) {
        return action.get();
    }

    @Transactional
    public void afterCommit(Runnable action) {
        event.fire(new AfterCommit(action));
    }

    void onCommit(@Observes(during = TransactionPhase.AFTER_SUCCESS) AfterCommit committed) {
        committed.action().run();
    }

}
