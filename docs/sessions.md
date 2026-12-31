# Sessions

[← Back to README](../README.md#documentation)

- [Logged-in sessions](#logged-in-sessions)
- [Private pages and the back button](#private-pages-and-the-back-button)
- [Blocked users](#blocked-users)

## Logged-in sessions

Every request of a logged-in session finds the user again by `findByCallerUniqueId` of your `SecurityUserStore` implementation.

- A change of the groups applies from the next request of each session, on every device.
- A change of the password or of MFA logs out the other sessions of the user.
- Every session is also logged out when the user is gone, see also [Blocked users](#blocked-users), has an email which is no longer verified while that is required, or must have MFA and has none.
  That last reason does not apply to a login by [your own check](login.md#login-by-your-own-check).

Return the primary key by `getCallerUniqueId` of your `SecurityUser` implementation, and find by it in `findByCallerUniqueId` of your `SecurityUserStore` implementation, as the javadocs of [`SecurityUser`](../src/main/java/org/omnifaces/security/SecurityUser.java) and [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) recommend.
The caller unique ID must never change, and never be given to another user.
An email is unique too, but a user can change it, which logs out every session of the user when it is the caller unique ID.
Another user can then get that email, and a session of the earlier user could go on as the new one when both have no password.
Only when your application never lets a user change the email, and never gives the email of a deleted user to a new one, you can delegate `getCallerUniqueId` to `getEmail`, and `findByCallerUniqueId` to `findByEmail`.

With `@SecurityConfig(refreshLoginOnUserChange = "false")`, a session keeps the groups of its login until it is logged out or expires, and none of the above is checked.
That is discouraged: a thief who is logged in then stays so after a password change, a password reset or a block of the user.

Finding the user costs one lookup per request of a logged-in session; the primary key has an index already, any other column needs one.
Faces resources cost none when the user was found less than a minute ago, so the images, scripts and stylesheets of a page do not add up.
A change of the user, such as another password, applies to those within a minute, and to everything else at once.
Configure your other static files by `@SecurityConfig(staticResourcePaths)`, and repeat the default, which it replaces:

```java
@SecurityConfig(…, staticResourcePaths = { "/jakarta.faces.resource/*", "/static/*", "*.png" })
public class YourApplicationConfig {
}
```

Name only static files: a page or a servlet would show the earlier groups for up to a minute.
When you cache the lookup, use a cache which all nodes of a cluster share or clear together.
Otherwise, a node with an old entry does not see a password change until that entry expires: old sessions stay logged in there, and a login with the new password fails.

A session ends when it is not used for the time of `<session-timeout>` in `web.xml`.
A session which stays in use ends 30 days after the login, as [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal1reauth) advises when one factor is enough.
Configure it by `@SecurityConfig(sessionMaxAge)`, from one minute to one year.
When your application [needs two factors for everyone](mfa.md#require-mfa), NIST advises [at most 24 hours](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal2reauth): set `sessionMaxAge = "P1D"` then.
A [remember me](remember-me.md) cookie logs in again after it, so do not set `rememberMeMaxAge` longer.
A session which the cookie logged in ends together with the remember me, unless that is sliding.
`0` turns the maximum off, which is discouraged: a thief of a session could then use it without end.

A login needs cookies: OmniSecurity automatically turns off session IDs in URLs, such as `;jsessionid=...`, because they leak, and does not start when your application turns them on again.
Do **not** call `changeSessionId` yourself: OmniSecurity already does.

## Private pages and the back button

After a logout, the back button of the browser must not show the private pages again, e.g. on a shared computer.
So each response of a logged-in session gets `Cache-Control: no-store`, and a logout sets a cookie which expires at once.
That cookie is needed for Chrome: it keeps pages in memory for its back button in spite of `no-store`, until a cookie changes.

In some browsers, the back button within your application then also loads the page again, and what the user typed there is lost.
The browser also loads your static files again for each page.
By default, Faces resources are excluded; exclude your other static files by `@SecurityConfig(staticResourcePaths)`, see [Logged-in sessions](#logged-in-sessions).
Your own filter or servlet can still set another `Cache-Control` header, e.g. for a download.

When the session expires, or is logged out from another device, no logout reaches the browser, and Chrome may still show the last pages for some minutes.
To prevent that too, map the [`CacheControlFilter`](https://showcase.omnifaces.org/filters/CacheControlFilter) of OmniFaces to your private pages: it sets such a cookie on each page, so Chrome never keeps one.
The back button then always loads the page again, and what the user typed there is lost.

When something else in your application does all of this, turn it off by `@SecurityConfig(preventPrivatePageCaching = "false")`.

## Blocked users

OmniSecurity has no flag for a blocked user: your `SecurityUserStore` and [`SecurityExternalLoginStore`](../src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java) implementations must ensure that their `find...(...)` methods do not return one.
That goes for `findByEmail` and `findByCallerUniqueId`, and for a [login by a provider](providers.md) also for `findByExternalLogin`.
When your application blocks a user, first commit the block, then call `revokeLogins(yourUser)` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java): it deletes every remember me of the user, and every link which was mailed already, except the one which [undoes an email change](email-links.md#undo-an-email-change).
The user can then no longer log in, and each session is logged out on its next request, unless you set `@SecurityConfig(refreshLoginOnUserChange = "false")`, which is [discouraged](#logged-in-sessions).

Do not block a user by letting `isEmailVerified()` return `false`: a password reset verifies the email again.

Override `isEmailInUse` of your `SecurityUserStore` implementation by a query which finds blocked users too.
[Sign-up](sign-up.md) then stores nothing for the email of a blocked user, mails nothing, and shows the same message as always.
A [login by a provider](providers.md) with that email is refused, and signs nobody up.
A user who asks to [change the email](email-links.md#email-change) to that one gets no link, but sees the same message as always.
Without that override, the sign-up or the email change fails on the unique constraint of the email, because `findByEmail` hides that user.
The example Jakarta Persistence implementation below assumes a boolean `blocked` column on your user table for simplicity, but any other approach is fine too, such as an enum status column.

```java
@Override
public Optional<YourUser> findByCallerUniqueId(String callerUniqueId) { // This must exclude blocked users.
    return Optional.ofNullable(entityManager.find(YourUser.class, Long.valueOf(callerUniqueId))).filter(user -> !user.isBlocked());
}

@Override
public Optional<YourUser> findByEmail(String email) { // This must exclude blocked users.
    return entityManager.createQuery("SELECT u FROM YourUser u WHERE u.email = :email AND u.blocked = FALSE", YourUser.class)
        .setParameter("email", email)
        .getResultStream()
        .findFirst();
}

@Override
public boolean isEmailInUse(String email) { // This must include blocked users.
    return entityManager.createQuery("SELECT COUNT(u) FROM YourUser u WHERE u.email = :email", Long.class)
        .setParameter("email", email)
        .getSingleResult() > 0;
}
```

[← Back to README](../README.md#documentation)
