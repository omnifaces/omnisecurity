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

import static java.util.stream.Collectors.joining;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;

import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityMessage;
import org.omnifaces.security.SecurityMessages;
import org.omnifaces.security.SecurityProviderStatus;

/**
 * The message of the last action of {@link SecurityAuthenticator} in the current request, which the request keeps. Its text is evaluated only when asked: most
 * REST endpoints never ask, and an expression can depend on the user whom the action changed. Without a current request, nothing is kept.
 *
 * @param error Whether the action failed.
 * @param texts The attributes of {@link SecurityMessages} which make up the text.
 */
public record ActionMessage(boolean error, List<Function<SecurityMessages, String>> texts) {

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
     * @param text The attribute of the text.
     */
    public static void keepSuccess(Function<SecurityMessages, String> text) {
        keep(false, List.of(text));
    }

    /**
     * Keeps the given message of an action which failed.
     *
     * @param text The attribute of the text.
     */
    public static void keepError(Function<SecurityMessages, String> text) {
        keep(true, List.of(text));
    }

    /**
     * Keeps the given message of an action which failed, or the {@link SecurityMessages#tooManyAttempts()} when a rate limit refused an attempt in the current
     * request.
     *
     * @param text The attribute of the text.
     */
    public static void keepFailure(Function<SecurityMessages, String> text) {
        keepError(isRateLimited() ? SecurityMessages::tooManyAttempts : text);
    }

    /**
     * Keeps the message of an action which succeeded or failed.
     *
     * @param succeeded Whether the action succeeded.
     * @param success The attribute of the text for {@link #keepSuccess(Function)}.
     * @param failure The attribute of the text for {@link #keepFailure(Function)}.
     * @return Whether the action succeeded.
     */
    public static boolean keep(boolean succeeded, Function<SecurityMessages, String> success, Function<SecurityMessages, String> failure) {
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
     * @param success The attribute of the text for {@link #keepSuccess(Function)}.
     * @return Whether the action succeeded.
     */
    public static boolean keepOfLink(boolean succeeded, Function<SecurityMessages, String> success) {
        if (succeeded) {
            keepSuccess(success);
        }
        else if (isRateLimited()) {
            keepError(SecurityMessages::tooManyAttempts);
        }

        return succeeded;
    }

    /**
     * Keeps the message of a login by a provider, or the linking of one, which ended with the given status.
     *
     * @param status The status.
     */
    public static void keep(SecurityProviderStatus status) {
        keep(isError(status), textsOf(status));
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
            .map(message -> new SecurityMessage(message.evaluate(SecuritySettings.of(request.getServletContext())), message.error));
    }

    private String evaluate(SecuritySettings settings) {
        return texts.stream().map(settings::getMessage).collect(joining(SEPARATOR));
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns whether the given status tells a failure.
     */
    static boolean isError(SecurityProviderStatus status) {
        return status != SecurityProviderStatus.LINKED;
    }

    /**
     * Returns the attributes of {@link SecurityMessages} whose texts tell the given status.
     */
    static List<Function<SecurityMessages, String>> textsOf(SecurityProviderStatus status) {
        return switch (status) {
            case LOGIN_FAILED -> List.of(SecurityMessages::loginFailed);
            case RATE_LIMITED -> List.of(SecurityMessages::tooManyAttempts);
            case NOT_LINKED -> List.of(SecurityMessages::providerNotLinked);
            case EMAIL_NOT_VERIFIED -> List.of(SecurityMessages::providerNotLinked, SecurityMessages::emailNotVerified);
            case EMAIL_VERIFICATION_SENT -> List.of(SecurityMessages::providerNotLinked, SecurityMessages::emailVerificationSent);
            case MFA_SETUP_REFUSED -> List.of(SecurityMessages::mfaSetupRefused);
            case LINKED -> List.of(SecurityMessages::providerLinked);
            case LINK_FAILED -> List.of(SecurityMessages::providerLinkFailed);
        };
    }

    private static void keep(boolean error, List<Function<SecurityMessages, String>> texts) {
        CurrentExchange.findRequest().ifPresent(request -> request.setAttribute(KEY, new ActionMessage(error, texts)));
    }

    private static boolean isRateLimited() {
        return CurrentExchange.findRequest().isPresent() && RateLimits.isMarked();
    }

}
