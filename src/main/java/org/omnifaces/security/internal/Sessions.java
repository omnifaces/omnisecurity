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

import static java.util.logging.Level.FINE;

import java.util.Optional;
import java.util.function.Consumer;
import java.util.logging.Logger;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

/**
 * Helpers for the HTTP session. A parallel request may invalidate the session at any time, upon which its methods throw {@link IllegalStateException}: these
 * helpers then see no session.
 */
public final class Sessions {

    private static final Logger logger = Logger.getLogger(Sessions.class.getName());

    private static final String UNUSABLE = "The session cannot be used, probably because a parallel request invalidated it.";

    private static final String REFUSED = "The server refuses the session, because it belongs to a login by another request.";
    private static final String REFUSAL = "com.ibm.websphere.servlet.session.UnauthorizedSessionRequestException";

    private static final String REMEMBERED_SESSION_KEY = Sessions.class.getName() + ".SESSION";
    private static final String EPOCH_KEY = Sessions.class.getName() + ".EPOCH";
    private static final String NO_EPOCH = "";
    private static final String MISSED_EPOCH = "missed";
    private static final String SERVER_PART_OF_ID = "[.:].*";

    /** One for all sessions, as each request can have its own object for the same session. */
    private static final Object ID_CHANGE = new Object();

    /**
     * The session of a request.
     *
     * @param session The session, or {@code null} when there is none, or when it is refused.
     * @param refused Whether the server refuses the session to the request. Open Liberty does so when another request logged in there while the given one is
     * not logged in, or as another user. It then refuses to create another one as well.
     */
    private record Found(HttpSession session, boolean refused) {

        boolean isNone() {
            return session == null && !refused;
        }

    }

    private Sessions() {
        throw new AssertionError();
    }

    /**
     * Lets the given request remember which epoch its session is in, unless it does already, see {@link #isOwn(HttpServletRequest)}. Call it before the request
     * reads anything else from its session. When the session got another ID than the one which the request sent already, e.g. while a request listener of the
     * application waited for the body, the request missed its epoch, and the session is not its own. The request also remembers the session itself, so that
     * {@link #invalidateIfAny(HttpServletRequest)} can still reach it when the server refuses it later. A session which is refused here already stays out of
     * reach, so on Open Liberty the first call must come from the authentication mechanism, to which it refuses nothing.
     *
     * @param request The request.
     */
    static void rememberEpoch(HttpServletRequest request) {
        if (request.getAttribute(EPOCH_KEY) == null) {
            var found = lookUp(request);
            request.setAttribute(REMEMBERED_SESSION_KEY, found.session());
            var epoch = find(found, EPOCH_KEY, String.class).orElse(NO_EPOCH); // First: a login by another request changes it after the ID.
            request.setAttribute(EPOCH_KEY, hasRequestedId(request, found) ? epoch : MISSED_EPOCH);
        }
    }

    /**
     * Returns the epoch which the given request remembers, see {@link #rememberEpoch(HttpServletRequest)}, or an empty string when the session had none.
     *
     * @param request The request.
     * @return The epoch.
     */
    static String epochOf(HttpServletRequest request) {
        return request.getAttribute(EPOCH_KEY) instanceof String epoch ? epoch : NO_EPOCH;
    }

    /**
     * Returns whether the session of the given request still is in the epoch in which the request started: no other request gave it a new ID since, by
     * {@link #changeIdIfAny(HttpServletRequest)}. A request keeps its session when the ID changes, so whoever sent it by an ID which leaked, and held back its
     * body, is else let into the login which another person made meanwhile.
     *
     * @param request The request.
     * @return Whether the session is still the one of the sender of the request.
     */
    static boolean isOwn(HttpServletRequest request) {
        return isOwn(request, lookUp(request));
    }

    /**
     * Gives the session of the given request a new ID, when it has a session, so that an ID which leaked before is of no use. A session which is not
     * {@link #isOwn(HttpServletRequest) its own} any more is invalidated: the new ID would let the sender into the login of another person. Requests do this
     * one by one, so that of two logins at the same time in one session, one stays.
     *
     * @param request The request.
     * @throws IllegalStateException When the session keeps its ID.
     */
    public static void changeIdIfAny(HttpServletRequest request) {
        synchronized (ID_CHANGE) {
            var found = lookUp(request);

            if (!isOwn(request, found)) {
                invalidateIfAny(request, found);
                return;
            }

            if (found.isNone()) {
                return;
            }

            try {
                var epoch = Tokens.generate();
                request.changeSessionId();
                request.getSession().setAttribute(EPOCH_KEY, epoch); // After the ID, so that a request by the old ID cannot own this epoch.
                request.setAttribute(EPOCH_KEY, epoch);
            }
            catch (IllegalStateException e) {
                requireGone(lookUp(request), e); // A login must not go on with the old ID.
            }
        }
    }

    /**
     * Gives the session of the given request a new ID, as {@link #changeIdIfAny(HttpServletRequest)} does, and creates one when it has none, or none of its
     * own. A new session gets a new ID as well, because a server may create it with the ID which the request sent, when a session of another application has
     * that ID. It then sets the given attribute, before a login at the same time in the same session can invalidate it.
     *
     * @param request The request.
     * @param name The name of the attribute.
     * @param value The value of the attribute, or {@code null} to remove it.
     * @throws IllegalStateException When the session keeps its ID.
     */
    static void createWithNewId(HttpServletRequest request, String name, Object value) {
        synchronized (ID_CHANGE) {
            var found = lookUp(request);

            if (!isOwn(request, found)) {
                invalidateIfAny(request, found);
                found = lookUp(request);
            }

            if (found.session() == null) {
                request.setAttribute(EPOCH_KEY, NO_EPOCH);
                request.setAttribute(REMEMBERED_SESSION_KEY, request.getSession());
            }

            changeIdIfAny(request);

            request.getSession().setAttribute(name, value);
        }
    }

    /**
     * Sets the attribute with the given name of the session of the given request, and creates a session when it has none. It does nothing when the server
     * refuses the session, because that belongs to a login by another request.
     *
     * @param request The request.
     * @param name The name of the attribute.
     * @param value The value of the attribute.
     */
    static void set(HttpServletRequest request, String name, Object value) {
        try {
            request.getSession().setAttribute(name, value);
        }
        catch (RuntimeException e) {
            requireRefusal(e);
        }
    }

    /**
     * Returns the attribute with the given name of the session of the given request, if it has one of the given type.
     *
     * @param <T> The type of the attribute.
     * @param request The request.
     * @param name The name of the attribute.
     * @param type The type of the attribute.
     * @return The attribute, if any.
     */
    static <T> Optional<T> find(HttpServletRequest request, String name, Class<T> type) {
        return find(lookUp(request), name, type);
    }

    /**
     * Sets the attribute with the given name of the session of the given request, if it has a session.
     *
     * @param request The request.
     * @param name The name of the attribute.
     * @param value The value of the attribute.
     */
    static void setIfAny(HttpServletRequest request, String name, Object value) {
        withSessionIfAny(lookUp(request).session(), session -> session.setAttribute(name, value));
    }

    /**
     * Removes the attribute with the given name from the session of the given request, if any.
     *
     * @param request The request.
     * @param name The name of the attribute.
     */
    static void remove(HttpServletRequest request, String name) {
        withSessionIfAny(lookUp(request).session(), session -> session.removeAttribute(name));
    }

    /**
     * Invalidates the session of the given request, if any, also when the server refuses it to the request.
     *
     * @param request The request.
     */
    static void invalidateIfAny(HttpServletRequest request) {
        invalidateIfAny(request, lookUp(request));
    }

    /**
     * Logs out the caller of the given request by {@link HttpServletRequest#logout()}. Open Liberty also invalidates the session in there, and Payara changes
     * its ID, and they stop halfway when a parallel request invalidated it first: without session, they log out entirely. A session which the server refuses to
     * the request is invalidated first.
     *
     * @param request The request.
     * @throws ServletException When the logout fails.
     * @throws RuntimeException When the logout fails while there is a session.
     */
    static void logout(HttpServletRequest request) throws ServletException {
        try {
            request.logout();
        }
        catch (RuntimeException e) { // Payara wraps the IllegalStateException.
            var found = lookUp(request);

            if (found.refused()) {
                invalidateIfAny(request, found);
            }
            else {
                requireGone(found, e);
            }

            request.logout();
        }
    }

    // Helpers ---------------------------------------------------------------------------------------------------------

    /**
     * Looks up the session of the given request. Decide by one lookup, because another request may log in between two of them.
     */
    private static Found lookUp(HttpServletRequest request) {
        try {
            return new Found(request.getSession(false), false);
        }
        catch (RuntimeException e) {
            requireRefusal(e);
            return new Found(null, true);
        }
    }

    /**
     * Throws the given exception, unless the server refused the session by it.
     */
    private static void requireRefusal(RuntimeException e) {
        if (!REFUSAL.equals(e.getClass().getName())) {
            throw e;
        }

        logger.log(FINE, REFUSED, e);
    }

    private static boolean isOwn(HttpServletRequest request, Found found) {
        var epoch = request.getAttribute(EPOCH_KEY);
        return epoch == null || !MISSED_EPOCH.equals(epoch) && !found.refused() && find(found, EPOCH_KEY, String.class).map(epoch::equals).orElse(true);
    }

    private static <T> Optional<T> find(Found found, String name, Class<T> type) {
        if (found.session() == null) {
            return Optional.empty();
        }

        try {
            return Optional.ofNullable(found.session().getAttribute(name)).filter(type::isInstance).map(type::cast);
        }
        catch (IllegalStateException e) {
            logger.log(FINE, UNUSABLE, e);
            return Optional.empty();
        }
    }

    private static void invalidateIfAny(HttpServletRequest request, Found found) {
        withSessionIfAny(found.refused() ? (HttpSession) request.getAttribute(REMEMBERED_SESSION_KEY) : found.session(), HttpSession::invalidate);
    }

    /**
     * Returns whether the session of the given request, if any, has the ID which the request sent, or is created by the request itself. The part of the ID
     * which names a server does not count, because a cluster changes it when another node takes over.
     */
    private static boolean hasRequestedId(HttpServletRequest request, Found found) {
        var session = found.session();
        var requestedId = request.getRequestedSessionId();

        if (session == null || requestedId == null) {
            return !found.refused();
        }

        try {
            return session.isNew() || withoutServer(session.getId()).equals(withoutServer(requestedId));
        }
        catch (IllegalStateException e) {
            logger.log(FINE, UNUSABLE, e);
            return true;
        }
    }

    private static String withoutServer(String sessionId) {
        return sessionId.replaceFirst(SERVER_PART_OF_ID, "");
    }

    /**
     * Throws the given exception, unless the given request has no session any more, which then caused it.
     */
    private static void requireGone(Found found, RuntimeException e) {
        if (found.session() != null) {
            throw e;
        }

        logger.log(FINE, UNUSABLE, e);
    }

    private static void withSessionIfAny(HttpSession session, Consumer<HttpSession> action) {
        if (session == null) {
            return;
        }

        try {
            action.accept(session);
        }
        catch (IllegalStateException e) {
            logger.log(FINE, UNUSABLE, e);
        }
    }

}
