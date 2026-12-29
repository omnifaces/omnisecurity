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

import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityConfig;
import org.omnifaces.security.SecurityMessage;
import org.omnifaces.security.SecurityProviderStatus;

/**
 * The message of the last action of {@link SecurityAuthenticator} in the current request, which the request keeps. Its text is evaluated only when asked: most
 * REST endpoints never ask, and an expression can depend on the user whom the action changed. Without a current request, nothing is kept.
 *
 * @param error Whether the action failed.
 * @param text Evaluates the text.
 */
public record ActionMessage(boolean error, Function<SecuritySettings, String> text) {

    private static final String KEY = ActionMessage.class.getName();
    private static final String SEPARATOR = " ";

    /**
     * Forgets the message of the current request: another action starts.
     */
    public static void forget() {
        CurrentExchange.findRequest().ifPresent(request -> request.removeAttribute(KEY));
    }

    /**
     * Keeps the given message of an action which succeeded.
     *
     * @param text Evaluates the text.
     */
    public static void keepSuccess(Function<SecuritySettings, String> text) {
        keep(false, text);
    }

    /**
     * Keeps the given message of an action which failed.
     *
     * @param text Evaluates the text.
     */
    public static void keepError(Function<SecuritySettings, String> text) {
        keep(true, text);
    }

    /**
     * Keeps the given message of an action which failed, or the {@link SecurityConfig#tooManyAttemptsMessage()} when a rate limit refused an attempt in the
     * current request.
     *
     * @param text Evaluates the text.
     */
    public static void keepFailure(Function<SecuritySettings, String> text) {
        keepError(isRateLimited() ? SecuritySettings::getTooManyAttemptsMessage : text);
    }

    /**
     * Keeps the message of an action which succeeded or failed.
     *
     * @param succeeded Whether the action succeeded.
     * @param success Evaluates the text for {@link #keepSuccess(Function)}.
     * @param failure Evaluates the text for {@link #keepFailure(Function)}.
     * @return Whether the action succeeded.
     */
    public static boolean keep(boolean succeeded, Function<SecuritySettings, String> success, Function<SecuritySettings, String> failure) {
        if (succeeded) {
            keepSuccess(success);
        }
        else {
            keepFailure(failure);
        }

        return succeeded;
    }

    /**
     * Keeps the message of an action which used a link. A failure has a message only when a rate limit refused it: the page of the link tells by itself that
     * the link is used or expired.
     *
     * @param succeeded Whether the action succeeded.
     * @param success Evaluates the text for {@link #keepSuccess(Function)}.
     * @return Whether the action succeeded.
     */
    public static boolean keepOfLink(boolean succeeded, Function<SecuritySettings, String> success) {
        if (succeeded) {
            keepSuccess(success);
        }
        else if (isRateLimited()) {
            keepError(SecuritySettings::getTooManyAttemptsMessage);
        }

        return succeeded;
    }

    /**
     * Keeps the message of a login by a provider, or the linking of one, which ended with the given status.
     *
     * @param status The status.
     */
    public static void keep(SecurityProviderStatus status) {
        keep(isError(status), settings -> String.join(SEPARATOR, textsOf(status, settings)));
    }

    /**
     * Returns the message of the current request, with its text evaluated.
     *
     * @return The message, if any.
     * @throws IllegalStateException When the current thread handles no request.
     */
    public static Optional<SecurityMessage> find() {
        var request = CurrentExchange.request();
        return Optional.ofNullable((ActionMessage) request.getAttribute(KEY))
            .map(message -> new SecurityMessage(message.text.apply(SecuritySettings.of(request.getServletContext())), message.error));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether the given status tells a failure.
     */
    static boolean isError(SecurityProviderStatus status) {
        return status != SecurityProviderStatus.LINKED;
    }

    /**
     * Returns the texts which tell the given status.
     */
    static List<String> textsOf(SecurityProviderStatus status, SecuritySettings settings) {
        return switch (status) {
            case LOGIN_FAILED -> List.of(settings.getLoginFailedMessage());
            case RATE_LIMITED -> List.of(settings.getTooManyAttemptsMessage());
            case NOT_LINKED -> List.of(settings.getProviderNotLinkedMessage());
            case EMAIL_NOT_VERIFIED -> List.of(settings.getProviderNotLinkedMessage(), settings.getEmailNotVerifiedMessage());
            case EMAIL_VERIFICATION_SENT -> List.of(settings.getProviderNotLinkedMessage(), settings.getEmailVerificationSentMessage());
            case MFA_SETUP_REFUSED -> List.of(settings.getMfaSetupRefusedMessage());
            case LINKED -> List.of(settings.getProviderLinkedMessage());
            case LINK_FAILED -> List.of(settings.getProviderLinkFailedMessage());
        };
    }

    private static void keep(boolean error, Function<SecuritySettings, String> text) {
        CurrentExchange.findRequest().ifPresent(request -> request.setAttribute(KEY, new ActionMessage(error, text)));
    }

    private static boolean isRateLimited() {
        return CurrentExchange.findRequest().isPresent() && RateLimits.isMarked();
    }

}
