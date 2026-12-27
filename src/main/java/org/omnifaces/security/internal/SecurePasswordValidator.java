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

import static org.omnifaces.security.internal.PasswordRules.HIGHEST_MAX_LENGTH;
import static org.omnifaces.security.internal.PasswordRules.LOWEST_MAX_LENGTH;
import static org.omnifaces.security.internal.PasswordRules.LOWEST_MIN_LENGTH;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import jakarta.enterprise.inject.spi.CDI;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintDeclarationException;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import org.omnifaces.security.SecurePassword;
import org.omnifaces.security.SecurityAuthenticator;
import org.omnifaces.security.SecurityUser;
import org.omnifaces.security.internal.PasswordRules.Run;

/**
 * Validates {@link SecurePassword} by {@link PasswordRules}. The words of the context come from the current request: the email of the logged-in user, the email
 * of the user of the password reset link in it, and the host of the base URL. They are looked up once per request.
 */
public class SecurePasswordValidator implements ConstraintValidator<SecurePassword, CharSequence> {

    private static final String CONTEXT_WORDS = SecurePasswordValidator.class.getName() + ".contextWords";
    private static final String INVALID_BOUNDS = "@SecurePassword(min) must be at least %d, and @SecurePassword(max) at least %d, at least min and at"
        + " most %d: %d, %d";

    private SecurePassword constraint;
    private Set<Run> runs;
    private List<String> commonWords;

    /**
     * Creates the validator. Jakarta Validation creates it.
     */
    public SecurePasswordValidator() {
    }

    @Override
    public void initialize(SecurePassword constraint) {
        var min = constraint.min();
        var max = constraint.max();

        if (min < LOWEST_MIN_LENGTH || max < LOWEST_MAX_LENGTH || max > HIGHEST_MAX_LENGTH || max < min) {
            throw new ConstraintDeclarationException(String.format(INVALID_BOUNDS, LOWEST_MIN_LENGTH, LOWEST_MAX_LENGTH, HIGHEST_MAX_LENGTH, min, max));
        }

        this.constraint = constraint;
        this.runs = PasswordRules.runsOf(constraint);
        this.commonWords = PasswordRules.commonWordsOf(constraint);
    }

    @Override
    public boolean isValid(CharSequence value, ConstraintValidatorContext context) {
        if (value == null) {
            return true;
        }

        if (PasswordRules.isTooLong(value)) {
            return refuse(context, constraint.tooLongMessage());
        }

        var password = PasswordRules.normalize(value.toString());
        var length = PasswordRules.length(password);

        if (length < constraint.min()) {
            return refuse(context, constraint.tooShortMessage());
        }

        if (length > constraint.max()) {
            return refuse(context, constraint.tooLongMessage());
        }

        var words = new ArrayList<>(commonWords);
        words.addAll(contextWords());

        if (PasswordRules.isMadeOf(password, runs, words)) {
            return refuse(context, constraint.message());
        }

        return true;
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Returns the words of the context of the current request, if any.
     *
     * @return The words of the context of the current request.
     */
    @SuppressWarnings("unchecked")
    static List<String> contextWords() {
        var request = CurrentExchange.findRequest();

        if (request.isEmpty()) {
            return List.of();
        }

        var words = (List<String>) request.get().getAttribute(CONTEXT_WORDS);

        if (words == null) {
            words = findContextWords(request.get());
            request.get().setAttribute(CONTEXT_WORDS, words);
        }

        return words;
    }

    private static List<String> findContextWords(HttpServletRequest request) {
        var authenticator = findAuthenticator();

        if (authenticator == null) {
            return List.of();
        }

        var words = new ArrayList<String>();
        authenticator.getUser().ifPresent(user -> addWordsOf(user, words));
        var settings = SecuritySettings.of(request.getServletContext());

        if (settings.hasLinks()) {
            var token = request.getParameter(settings.getTokenParameter());
            authenticator.getPasswordResetUser(token).ifPresent(user -> addWordsOf(user, words));
            authenticator.getEmailChangeUndo(token).ifPresent(email -> words.addAll(PasswordRules.wordsOf(email)));
            words.addAll(PasswordRules.wordsOfURL(settings.getBaseURL()));
        }

        return List.copyOf(words);
    }

    private static SecurityAuthenticator findAuthenticator() {
        try {
            var instance = CDI.current().select(SecurityAuthenticator.class);
            return instance.isResolvable() ? instance.get() : null;
        }
        catch (IllegalStateException e) {
            return null;
        }
    }

    private static void addWordsOf(SecurityUser user, List<String> words) {
        words.addAll(PasswordRules.wordsOf(user.getEmail()));
    }

    private static boolean refuse(ConstraintValidatorContext context, String message) {
        context.disableDefaultConstraintViolation();
        context.buildConstraintViolationWithTemplate(message).addConstraintViolation();
        return false;
    }

}
