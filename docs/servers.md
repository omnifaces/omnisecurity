# Server configuration

[← Back to README](../README.md#documentation)

Declare UTF-8 for requests in `web.xml`:

```xml
<request-character-encoding>UTF-8</request-character-encoding>
```

Browsers do not tell the encoding of a form, and without this a server may read it as ISO-8859-1 in a servlet or REST endpoint, while Faces reads UTF-8.
A password with e.g. `é`, which was set on a Faces page, then fails there.

Send the session cookie only over HTTPS in production, also by `web.xml`:

```xml
<session-config>
    <cookie-config>
        <secure>true</secure>
    </cookie-config>
</session-config>
```

Some servers, such as WildFly, otherwise leave out `Secure`, also over HTTPS, and the browser then sends the cookie over `http` as well.
Leave it out during development over `http` on another host than `localhost`: the login does not work there with it.
OmniSecurity itself always makes the session cookie `HttpOnly`, so that no script can read it.

GlassFish, Payara and TomEE need no server change.
TomEE has OpenJPA, for which the samples of the entities and stores need a small change: see the javadoc of [`SecurityToken`](../src/main/java/org/omnifaces/security/SecurityToken.java) and [`SecurityTokenStore`](../src/main/java/org/omnifaces/security/SecurityTokenStore.java).
Open Liberty needs the feature `concurrent` for `signUp`, `sendEmailVerification`, `sendPasswordReset`, `sendEmailChange`, `sendMagicLink` and `sendAccountDeletion`, next to the features of your application.

WildFly checks the caller of a Jakarta Security login against its own Elytron security domain as well, which knows nothing about the users of your application.
The login then fails with `ELY01177: Authorization failed`.
Turn off `integrated-jaspi` with the WildFly CLI, and reload:

```
/subsystem=undertow/application-security-domain=other:write-attribute(name=integrated-jaspi, value=false)
reload
```

With `<distributable/>` in `web.xml`, WildFly answers status 500 to the second of two logins at the same time in one session, such as by a double click, while the first one succeeds.
So disable the login button after the first click.

Some warnings in the log hold the caller unique ID: when a remember me cookie which was replaced already is used again, which may be a stolen one, and when a user cannot be found after login.
When `getCallerUniqueId` of [`SecurityUser`](../src/main/java/org/omnifaces/security/SecurityUser.java) returns the email, treat the log as personal data.

[← Back to README](../README.md#documentation)
