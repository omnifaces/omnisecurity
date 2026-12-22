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
package org.omnifaces.security.internal;

import java.util.ArrayList;
import java.util.List;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Records the warnings which a class logs.
 */
final class RecordedLog extends Handler {

    interface Action<E extends Exception> {

        void run() throws E;

    }

    private final List<String> warnings = new ArrayList<>();

    private RecordedLog() {
    }

    /**
     * Returns the messages of the warnings which the given class logs while the given action runs.
     */
    static <E extends Exception> List<String> of(Class<?> type, Action<E> action) throws E {
        var logger = Logger.getLogger(type.getName());
        var log = new RecordedLog();
        logger.addHandler(log);

        try {
            action.run();
        }
        finally {
            logger.removeHandler(log);
        }

        return log.warnings;
    }

    @Override
    public void publish(LogRecord record) {
        if (record.getLevel() == Level.WARNING) {
            warnings.add(record.getMessage());
        }
    }

    @Override
    public void flush() {
        // It keeps no buffer.
    }

    @Override
    public void close() {
        // It keeps no resource.
    }

}
