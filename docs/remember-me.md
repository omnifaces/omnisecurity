# Remember me

[← Back to README](../README.md#documentation)

A login with remember me lasts beyond the session.
Pass the value of a checkbox as `rememberMe`, see the examples below.

OmniSecurity then sets a cookie with a random token, and stores the hash of the token by the [`SecurityTokenStore`](../src/main/java/org/omnifaces/security/SecurityTokenStore.java) implementation of your application.
When the session expired, the cookie logs in again.
Each such login replaces the token by a new one.

When the user leaves a page with a `@ViewScoped` bean of [OmniFaces](https://omnifaces.org), the request which destroys that bean does not log in by the cookie, because the browser may close before it stores the new token.
This needs OmniFaces 5.5.5, 4.7.15 or 3.14.26, or newer.
When the application saves the view state at the client, or the browser is an old one without `fetch` with `keepalive`, it needs 5.5.9, 4.7.20 or 3.14.30, or newer.

The old token logs in for one more minute, for requests which were sent with it at the same time.
When it is used after that, it is taken as stolen, and all remember me tokens of the user are deleted.
That also happens when the response with the new token did not reach the browser, e.g. because the user navigated away: the user then logs in again by password.

The old token stays in the token store until it expires, for this detection.
Logout deletes the token; its cookie is removed on logout or on its next use.
When another request replaced the token of that cookie already, a thief may have the new one, so logout then deletes all remember me tokens of the user.

A login with remember me lasts 30 days by default, counted from the login itself: a login by the cookie does not extend it.
A session which the cookie logged in ends at that moment as well.
When a browser sends several requests with the same cookie at the same time, e.g. when it restores its tabs, that session may end after 8 hours, and the cookie then logs in again.
Configure it by `@SecurityConfig(rememberMeMaxAge)`, as `java.time.Duration` takes it, from one day to one year, e.g. 14 days.

```java
@SecurityConfig(…, rememberMeMaxAge = "P14D")
public class YourApplicationConfig {
}
```

With `@SecurityConfig(rememberMeSliding = "true")`, each login by the cookie starts that time again.
Whoever comes back in time then stays logged in, without an absolute maximum, and so does a thief of the cookie until it is noticed.
[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal1reauth) advises a new login after at most 30 days when one factor is enough, so leave it off, and configure at most 30 days, when you want to follow that.
When your application [needs two factors for everyone](mfa.md#require-mfa), NIST advises [at most 24 hours](https://pages.nist.gov/800-63-4/sp800-63b/aal/#aal2reauth): set `rememberMeMaxAge = "P1D"` then.

Let your token entity implement [`SecurityToken`](../src/main/java/org/omnifaces/security/SecurityToken.java); its javadoc shows the recommended table and Jakarta Persistence entity.
Provide a custom implementation of [`SecurityTokenStore`](../src/main/java/org/omnifaces/security/SecurityTokenStore.java) as a CDI bean; its javadoc shows the recommended Jakarta Persistence based implementation.
When using Jakarta Persistence, refer to the user by `getReference` and not by `merge`, which would write its stale state back.

To make every remember me of a user stop working, e.g. when the user asks to forget all devices, call `forgetRememberMe(yourUser)` of [`SecurityAuthenticator`](../src/main/java/org/omnifaces/security/SecurityAuthenticator.java), or `forgetRememberMe()` of the `#{security}` managed bean for the logged-in user.
A session which is logged in already stays logged in, see also [Logged-in sessions](sessions.md#logged-in-sessions).
A password reset, an [undo of an email change](email-links.md#undo-an-email-change), a password change by `changePassword` and [turning MFA on](mfa.md#turn-mfa-on-and-off) forget every remember me by themselves, the one of the current device included.
When your application changes the password hash by itself, call `revokeLogins(yourUser)` after it: a session which is logged out because of the new password hash would else log in again by its remember me cookie, and a link which was mailed before would still work.

OmniSecurity provides its own `RememberMeIdentityStore` and your application must not have its own, else its deployment fails.
The cookie is `JREMEMBERMEID` and `HttpOnly`.
On a secure request, it is also `Secure`, and its name starts with `__Host-` for an application at the root, else with `__Secure-`.
By such a prefix, the browser refuses the cookie unless it was set over HTTPS, so that nobody can plant one over plain HTTP; with `__Host-`, another subdomain cannot plant one either.
Behind a proxy which terminates TLS, configure the server to take the forwarded protocol, else the cookie goes out without `Secure` and without prefix.
Jakarta Security offers no `SameSite` for it, so the default of the browser applies.

<details open>
<summary><b>Faces</b></summary>

```xml
<h:selectBooleanCheckbox value="#{yourLoginBacking.rememberMe}" />
<h:commandButton value="Login" action="#{security.login(yourLoginBacking.email, yourLoginBacking.password, yourLoginBacking.rememberMe)}">
    <f:ajax execute="@form" render=":messages" />
</h:commandButton>
```

`forgetRememberMe` of the `#{security}` managed bean lets the logged-in user forget all devices, the current one included.
The user stays logged in.
It shows `@SecurityMessages(rememberMeForgotten)`, and throws an exception when nobody is logged in.

```xml
<h:form>
    <h:commandButton value="Forget all devices" action="#{security.forgetRememberMe}">
        <f:ajax render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" />
```

</details>

<details>
<summary><b>Servlet</b></summary>

In the `doPost` of the `YourLoginServlet` of [Login](login.md), pass it to `loginAndRedirect`.
A checkbox which is not checked sends no parameter.

```java
var email = request.getParameter("email");
var password = request.getParameter("password");
var rememberMe = request.getParameter("rememberMe") != null;

if (!authenticator.loginAndRedirect(email, password, rememberMe)) {
```

</details>

<details>
<summary><b>REST</b></summary>

In the `YourLoginResource` of [Login](login.md), pass it to `login`.
The client sends `rememberMe=true`, and must keep the cookies.

```java
public Response login(@FormParam("email") String email, @FormParam("password") String password, @FormParam("rememberMe") boolean rememberMe) {
    return authenticator.login(email, password, rememberMe) == AuthenticationStatus.SUCCESS
```

</details>

[← Back to README](../README.md#documentation)
