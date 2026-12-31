# Cross-site requests

[← Back to README](../README.md#documentation)

Another site can let the browser of a logged-in user post a form to your application, e.g. to log out or to unlink a provider (CSRF).
Faces refuses such a post of a form by its view state, unless the view is stateless (`<f:view transient="true">`), or the application saves the state at the client (`jakarta.faces.STATE_SAVING_METHOD` is `client`): that state is not bound to a session, so an attacker can use one of their own.
Such a view or application, a servlet and a REST endpoint have no such protection, also those in the examples of this documentation, and neither has the login itself.
OmniSecurity refuses such requests: each `POST`, `PUT`, `PATCH`, `DELETE` and the like from another site gets status 403, before any filter of your application runs.
Without further configuration, it goes by the `Sec-Fetch-Site` header, which every current browser sends over `https` and at `localhost`.
Configure the URL of your application to also refuse such requests of an old browser, and over `http`, by the `Origin` header:

```java
@SecurityConfig(…, baseURL = "https://example.com")
public class YourApplicationConfig {
}
```

To allow such requests, set `refuseCrossSiteRequests = "false"`.
That is discouraged: another site can then post to a servlet or a REST endpoint in the name of a logged-in user.
When only some sites have to post, allow those by `additionalAllowedOrigins`, as below.
With `baseURL`, your application also needs a [`SecurityTokenStore`](../src/main/java/org/omnifaces/security/SecurityTokenStore.java), unless it only has it for its external login providers, see also [Links by mail](email-links.md#links-by-mail).
The origin of `baseURL` is always allowed.
A subdomain is another origin, so when you have a frontend on another host, allow it on top of `baseURL`.
Do the same for another site which has to post to your application via the browser, such as the payment page of a provider:

```java
@SecurityConfig(…,
    baseURL = "https://example.com",
    additionalAllowedOrigins = { "https://app.example.com", "https://pay.example.org" })
public class YourApplicationConfig {
}
```

Whoever controls such an origin can act for each logged-in user, so allow only your own, or one which you trust to do so.
A page which sends the `Origin` header `null`, e.g. by `Referrer-Policy: no-referrer`, cannot be allowed.

A browser tells by the `Sec-Fetch-Site` header whether a request comes from your application itself, so it also works at `localhost` during development.
An old browser does not send it, and no browser does over `http` on another host than `localhost`; with `baseURL`, the `Origin` header must then be one of the allowed origins.
So when you test over `http` on the address of your computer, e.g. with a phone, allow that origin as well, or let `baseURL` be that address.
Do not send `Referrer-Policy: no-referrer` with your own pages: such a browser then sends `Origin: null`, which is refused.
`same-origin` and `strict-origin` work.
A request without both headers comes from another client than a browser, such as `curl` or a native app, and is let through.

Faces takes a `GET` with the request parameter `jakarta.faces.ViewState` as a submit of the view, so a link could run an action.
A form of Faces always posts, so OmniSecurity refuses each such `GET` with status 403, also one which comes from your application itself.

It does not protect any other `GET`, so never let a `GET` change anything.
The one exception is the handshake of a WebSocket: it is a `GET`, but it lets a page read and send messages in the name of the user.
OmniSecurity refuses it as it does a `POST`, unless its `Origin` header has the same host and port as its `Host` header.
Over `https`, it also refuses one from the `http` address of the same host; behind a proxy which terminates TLS, that needs a server which takes the forwarded protocol.
Chrome sends no `Sec-Fetch-Site` header with it, so set `baseURL` when your application has a `@ServerEndpoint`: without it, such a handshake is let through.
When a proxy in front changes the `Host` header, only `baseURL` and `additionalAllowedOrigins` tell which origins are allowed.
Some servers forward a refused `POST` as a `POST` to your own error page for status 403; the response is then empty, without that page.
On most servers, that also holds for a refused `GET`.
`SameSite=Lax` on the session cookie is not enough with [remember me](remember-me.md), because Jakarta Security offers no `SameSite` for its cookie, which then logs in instead.

[← Back to README](../README.md#documentation)
