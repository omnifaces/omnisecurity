# Rate limits

[← Back to README](../README.md#documentation)

OmniSecurity limits the attempts per client, per email and per user, so that a script cannot try passwords and codes or flood a mailbox.
Configure the limits by these settings of [`@SecurityConfig`](../src/main/java/org/omnifaces/security/SecurityConfig.java):

| Setting | Default | Counts |
|---|---|---|
| `clientRateLimit` | `20/PT1M` | every password login, password change, email change request, account deletion request, turning on of MFA, linking of a provider, code, sign-up, sending of a link, use of a link and return from a provider to a login which waits for it, together, per IP address of the client |
| `loginRateLimit` | `10/PT1M` | every password login, password change, email change request, account deletion request, and turning on of MFA or linking of a provider by password, per email |
| `mfaRateLimit` | `5/PT15M` | every code of an authenticator app and recovery code, the valid ones included and also for an email change or account deletion, per user |
| `linkRateLimit` | `3/PT15M` | every sending of a link, per email and per kind: email verification together with sign-up, password reset, email change, magic link, and account deletion; an email change counts by the new email, and also by the current one |
| `rateLimitMaxCounters` | `100000` | the most counters in the memory of each node |

A limit is a number of attempts, a slash, and a duration of at least one second and at most one day, e.g. `20/PT1M` for 20 per minute.
The number of attempts is at most 1000; for more, set `0` and limit in front of your application.
`0` turns a limit off.
That is discouraged, unless something in front of your application limits the same: a script can otherwise try passwords and codes, or flood a mailbox, without end.

The limit per email stops an attacker who tries many passwords for one account from many IP addresses.
It does not stop an attacker who goes on for weeks: [block the password](#block-the-password-after-too-many-failures) for that.
The limit per client caps the work which one client causes, since hashing or checking a password costs a lot of CPU on purpose.
Users behind one router share one IP address, so keep that one generous.

The limits do not count a sign-up which your application does by itself, so limit it there or in front of it.
Unknown emails count as well, so a limit tells nothing about whether an email is registered.
An IPv6 client counts by its `/56` network prefix, which one client usually has as a whole, and an IPv4-mapped or NAT64 address by its IPv4 address.
A `+tag` in the local part of an email does not count, so that `john+shop@example.com` counts as `john@example.com`; the user is still found by the email with its tag, unless `findByEmail` of your [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) implementation drops it.
A limit per email counts by the email as given, and also by the email of the user which your `SecurityUserStore` implementation finds, so that every spelling which finds one user counts together, also when its database ignores accents.
A refusal by the latter looks like a wrong password, and for a link nothing is sent, so that it tells nothing about whether an email is registered either.

When a limit refuses an attempt, the `#{security}` managed bean shows `@SecurityMessages(tooManyAttempts)`.
Without Faces, `login` and `loginByCode` return `SEND_FAILURE` as for a wrong password or code, `changePassword` and `disableMfa` return `false`, `enableMfa` and `replaceRecoveryCodes` return an empty list, and `signUp` and the `send...` methods return `false`.
The methods which use a link then fail as for a used or expired link, but the link stays usable: `loginByMagicLink` returns `SEND_FAILURE`, and `verifyEmail`, `resetPassword`, `changeEmail`, `undoEmailChange` and `deleteAccount` return `false`.
`isRateLimited()` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java) then returns `true`, e.g. to answer a REST client with status 429, and `getLastMessage()` returns the same message.
The limit per email refuses only the password login: a login by remember me, by magic link, by a provider or by your own check goes on, so whoever exhausts it cannot lock the user out.
The links have a limit of their own, so the sending of links cannot block the password login, nor the other way round.
Each kind of link has its own count, so whoever exhausts it for a user does not block the other kinds.
Whoever exhausts the one of the password reset or the magic link does not lock the user out either: the last link is in the mailbox of the user, and works.

The IP address of the client is `getRemoteAddr()` of the request.
OmniSecurity never reads `X-Forwarded-For` itself, because the client chooses it.
Behind a reverse proxy, let the server take the IP address of the client from that header, e.g. by `proxy-address-forwarding` on the HTTP listener of WildFly, or else all clients share the address of the proxy.
Then let the proxy overwrite the header rather than append to it.
The usual `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` of nginx and the default `ProxyAddHeaders On` of Apache append the address of the client to whatever the client sent, and the server takes the first address, which the client wrote itself.
So in nginx:

```
proxy_set_header X-Forwarded-For $remote_addr;
```

And in Apache:

```
ProxyAddHeaders Off
RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"
```

Each node counts in its own memory, so with several nodes a client gets each limit once per node.
It keeps at most `@SecurityConfig(rateLimitMaxCounters)` counters, at least 1000: one per client, per email, per user and per limit, and a password login or the sending of a link may take two per email.
When they are all in use and none has expired, an attempt which needs a new counter is refused, so that filling them does not bypass a limit, while the clients and emails which have a counter go on as usual.
Whoever has many IP addresses can so lock out new clients until the counters expire, at most the longest window.
To count in a store which every node shares, provide a CDI bean of [`SecurityRateLimiter`](../src/main/java/org/omnifaces/security/SecurityRateLimiter.java).
An email or caller unique ID in its keys is hashed by unsalted SHA-256: pseudonymized, not anonymous, so treat the keys as personal data.

## Block the password after too many failures

A rate limit starts again after its window, so it slows guessing down but never stops it.
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#throttle) asks to disable a password after at most 100 failures in a row.
In OmniSecurity, it is off by default, but you can optionally configure that as follows:

```java
@SecurityConfig(…, maxLoginFailures = 100)
public class YourApplicationConfig {
}
```

Wrong passwords and wrong MFA codes of a user count together.
A code which confirms the setup of MFA does not count.
The right password of a user without MFA sets the count back to zero, and so does a right MFA code of a user who has MFA.

**Only a password reset unblocks the password; waiting does not.**
So offer a [password reset](email-links.md#password-reset), and tell the user about it where the login fails, e.g. "Is your password right? Then reset it."
An [undo of an email change](email-links.md#undo-an-email-change) sets a new password too, so it also unblocks it.
To let an administrator unblock it, call `resetLoginFailures(yourUser)` of your `SecurityUserStore` implementation.

A blocked password is refused as a wrong one, also when it is right, so that it does not tell whether the email is registered.
A login by magic link, by a provider, by remember me or by your own check goes on, its MFA code included: that one has only the rate limit.
A login by password which waits for its MFA code ends when the password gets blocked.
A session which is logged in already goes on, but it cannot turn MFA off or replace the recovery codes until the password reset.

Before you turn it on, consider this:

- Whoever knows the email of a user can block the password by wrong ones, with the default `loginRateLimit` within 10 minutes.
- It needs a column `login_failures`, `getLoginFailures()` of your [`SecurityUser`](../src/main/java/org/omnifaces/security/SecurityUser.java) implementation, and `addLoginFailure` and `resetLoginFailures` of your `SecurityUserStore` implementation, as their javadocs show.
  When one is missing, the application does not start, and the exception names it.
  When a producer method creates your `SecurityUserStore` implementation, or its user type is an interface or abstract, the first call of the missing method throws it.
- A wrong password for a registered email costs a write to the database, and one for an unknown email does not.
  Who measures the response time of many logins may so learn whether an email is registered.

[← Back to README](../README.md#documentation)
