# OmniSecurity

Utilities which take the boilerplate out of [Jakarta Security](https://jakarta.ee/specifications/security/).

OmniSecurity builds on Jakarta Security and does not replace it.
The application keeps its own user entity and its own user service.
It lets them implement two interfaces, and OmniSecurity does the rest of the login by password or by magic link: the redirect to the login page, the return to the page which asked for login, and the hashing of passwords.
So the application needs no `HttpAuthenticationMechanism` and no `IdentityStore` of its own.

**Status: under development.**
Nothing has been released yet.
OmniSecurity 0.x for Java EE 7 was the precursor of [Soteria](https://github.com/eclipse-ee4j/soteria), the reference implementation of Jakarta Security.
Its core concepts were standardized as JSR 375, later Jakarta Security, and the code moved on as Soteria.
Its archived code is on the [`archive`](https://github.com/omnifaces/omnisecurity/tree/archive) branch.

## Requirements

- Java 17 or newer
- Jakarta EE 11 or newer (Jakarta Security 4.0)
- The OmniSecurity JAR in `WEB-INF/lib` of the web application, not in a shared library
- When `web.xml` has `<absolute-ordering>`: `<name>omnisecurity</name>` or `<others/>` in it
- On TomEE: no `metadata-complete="true"` in `web.xml`, because TomEE then switches off CDI, and with it Jakarta Security; OmniSecurity then fails the deployment

## Concepts

| Application | Uses | Purpose |
|---|---|---|
| Configuration class | [`@SecurityConfig`](src/main/java/org/omnifaces/security/SecurityConfig.java) | login, landing and logout pages, messages, remember me and magic link settings; optional |
| User entity | [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java) | caller name (unique; the email by default, override it, together with `SecurityUserStore#findByCallerName`, for a name which survives an email change), groups, email, password hash |
| User service | [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) | find users, change password hashes |
| Password hasher | [`SecurityPasswordHasher`](src/main/java/org/omnifaces/security/SecurityPasswordHasher.java) | hash and verify passwords by another algorithm than the built-in PBKDF2; optional |
| Token entity | [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java) | user and expiry of a stored token; only for remember me and magic links |
| Token service | [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) | persist, find, update and delete tokens by their hash; only for remember me and magic links |
| Mailer | [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) | mail magic links; only for `sendMagicLink` |
| Sign-up and password change | [`SecurityPasswords`](src/main/java/org/omnifaces/security/SecurityPasswords.java) | hash a password to store; optional |
| Login code without Faces | [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java) | log in and out, magic links, remember me; for servlets, REST and filters |
| Faces pages | [`#{security}`](src/main/java/org/omnifaces/security/SecurityFacade.java) | log in and out, current user, messages; renamed by `beanName` |

To store a password, e.g. on sign-up, inject [`SecurityPasswords`](src/main/java/org/omnifaces/security/SecurityPasswords.java) and store `hash(password)` as the password hash.

## Usage

Configure OmniSecurity by [`@SecurityConfig`](src/main/java/org/omnifaces/security/SecurityConfig.java) on one class of the application.
Every attribute has a default, see its javadoc.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/")
public class ApplicationConfig {
}
```

The attributes take expressions too, e.g. a landing page by role.
Declare the role, by `<security-role>` in `web.xml` or by `@DeclareRoles`.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "#{request.isUserInRole('ADMIN') ? '/admin/' : '/user/'}")
public class ApplicationConfig {
}
```

Every string attribute takes these expressions:

- `${config:some.key}`: MicroProfile Config, when the server provides it
- `${env:SOME_VARIABLE}`: an environment variable
- `${sys:some.property}`: a system property
- `${bean.property}`: EL by the CDI beans of the application
- `#{bean.property}`: EL, evaluated on every use, so it can follow the request; within a Faces request it can name a resource bundle, e.g. `#{i18n.loginFailed}`

A `${...}` expression is resolved once, at the latest when the application starts, and cached in application scope, so a missing value fails the deployment.
Use `#{...}` to evaluate it on every access instead.

Let your user entity implement [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java); its javadoc shows the recommended table and JPA entity.
Let your user service implement [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) so OmniSecurity can find users and change their password hashes.

```java
@ApplicationScoped
@Transactional
public class UserService implements SecurityUserStore<User> {

    @PersistenceContext
    private EntityManager entityManager;

    @Override
    public Optional<User> findByEmail(String email) {
        return entityManager.createQuery("SELECT u FROM User u WHERE u.email = :email", User.class)
            .setParameter("email", email)
            .getResultStream()
            .findFirst();
    }

    @Override
    public void updatePasswordHash(User user, String passwordHash) {
        entityManager.merge(user).setPasswordHash(passwordHash);
    }
}
```

Protect pages the usual way, e.g. in `web.xml`.
A request for a protected page then goes to the login page.

```xml
<security-constraint>
    <web-resource-collection>
        <web-resource-name>user</web-resource-name>
        <url-pattern>/user/*</url-pattern>
    </web-resource-collection>
    <auth-constraint>
        <role-name>**</role-name>
    </auth-constraint>
</security-constraint>
```

With Faces, the OmniSecurity-provided `#{security}` bean does the login, the logout and the current user.
After login, it returns to the page which asked for login, else to the landing page.
A failed login shows the login failed message as a global `FacesMessage`.
The `loginForm` is a `@Named @RequestScoped` bean of the application with `email` and `password` properties.

```xml
<h:form>
    <h:inputText value="#{loginForm.email}" />
    <h:inputSecret value="#{loginForm.password}" />
    <h:commandButton value="Login" action="#{security.login(loginForm.email, loginForm.password)}">
        <f:ajax execute="@form" render=":messages" />
    </h:commandButton>
</h:form>
<h:messages id="messages" globalOnly="true" />
```

```xml
<h:form>
    <h:commandButton value="Logout" action="#{security.logout}">
        <f:ajax />
    </h:commandButton>
</h:form>
<p>#{security.user.email}</p>
```

To give the bean another name, e.g. because the application has a `#{security}` bean of its own, set `beanName`.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/", beanName = "sec")
public class ApplicationConfig {
}
```

Then use `#{sec.…}` instead of `#{security.…}`, e.g. `#{sec.user.email}`.

Without Faces, e.g. in a servlet, inject [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java).
It finds the current request and response itself, so call it from a filter, a servlet, a Jakarta REST resource, or code which they call on their thread.
It does not work from a request listener, an authentication mechanism which the container calls before the filter chain, or another thread.
Its `loginAndRedirect` redirects after login, as the `#{security}` bean does, and returns `false` when the login failed.
This servlet is the login page, by `@SecurityConfig(loginPage = "/login")`.

```java
@WebServlet("/login")
public class LoginServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        request.getRequestDispatcher("/WEB-INF/login.jsp").forward(request, response);
    }

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
        if (!authenticator.loginAndRedirect(request.getParameter("email"), request.getParameter("password"))) {
            request.setAttribute("error", "Login failed.");
            request.getRequestDispatcher("/WEB-INF/login.jsp").forward(request, response);
        }
    }
}
```

Its `logoutAndRedirect` logs out and redirects to the configured `logoutPage`.

```java
@WebServlet("/logout")
public class LogoutServlet extends HttpServlet {

    @Inject
    private SecurityAuthenticator authenticator;

    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        authenticator.logoutAndRedirect();
    }
}
```

A REST endpoint, which answers by status code and not by redirect, uses `login` instead: it returns the `AuthenticationStatus`.
Its `logout` logs out without redirect.

```java
@Path("")
@RequestScoped
public class LoginResource {

    @Inject
    private SecurityAuthenticator authenticator;

    @POST
    @Path("login")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    public Response login(@FormParam("email") String email, @FormParam("password") String password) {
        return authenticator.login(email, password) == AuthenticationStatus.SUCCESS
            ? Response.noContent().build()
            : Response.status(Status.UNAUTHORIZED).build();
    }

    @POST
    @Path("logout")
    public Response logout() {
        authenticator.logout();
        return Response.noContent().build();
    }
}
```

A REST endpoint only gets `SUCCESS` or `SEND_FAILURE`, unless the application adds a mechanism which writes the response itself.

### Remember me

A login with remember me lasts beyond the session.
Pass the value of a checkbox as `rememberMe`.

```xml
<h:selectBooleanCheckbox value="#{loginForm.rememberMe}" />
<h:commandButton value="Login" action="#{security.login(loginForm.email, loginForm.password, loginForm.rememberMe)}" />
```

Without Faces, it is `loginAndRedirect(email, password, rememberMe)` or `login(email, password, rememberMe)` on the injected `SecurityAuthenticator`.

OmniSecurity then sets a cookie with a random token, and stores the hash of the token by the [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) of the application.
When the session expired, the cookie logs in again.
Each such login replaces the token by a new one, and the login lasts again as long as configured.
The old token logs in for one more minute, for requests which were sent with it at the same time.
When it is used after that, it is taken as stolen, and all remember me tokens of the user are deleted.
That also happens when the response with the new token did not reach the browser, e.g. because the user navigated away: the user then logs in again by password.
The old token stays in the token store until it expires, for this detection.
Logout deletes the token; its cookie is removed on logout or on its next use.
A login with remember me lasts 30 days by default.
Configure it by `rememberMeMaxAge`, as `java.time.Duration` takes it, from one day to one year, e.g. 14 days.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/", rememberMeMaxAge = "P14D")
public class ApplicationConfig {
}
```

Let your token entity implement [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java); its javadoc shows the recommended table and JPA entity.
Let your token service implement `SecurityTokenStore`.

```java
@ApplicationScoped
@Transactional
public class TokenService implements SecurityTokenStore<User> {

    @PersistenceContext
    private EntityManager entityManager;

    @Override
    public void persist(User user, String hash, SecurityTokenType type, Instant expires) {
        entityManager.persist(new LoginToken(entityManager.merge(user), hash, type, expires));
    }

    @Override
    public Optional<LoginToken> find(String hash, SecurityTokenType type) {
        return entityManager.createQuery("SELECT t FROM LoginToken t WHERE t.hash = :hash AND t.type = :type AND t.expires > :now", LoginToken.class)
            .setParameter("hash", hash)
            .setParameter("type", type)
            .setParameter("now", Instant.now())
            .getResultStream()
            .findFirst();
    }

    @Override
    public boolean update(String hash, SecurityTokenType type, Instant expires) {
        return entityManager.createQuery("UPDATE LoginToken t SET t.type = :type, t.expires = :expires WHERE t.hash = :hash AND t.type <> :type")
            .setParameter("type", type)
            .setParameter("expires", expires)
            .setParameter("hash", hash)
            .executeUpdate() > 0;
    }

    @Override
    public boolean delete(String hash) {
        return entityManager.createQuery("DELETE FROM LoginToken t WHERE t.hash = :hash").setParameter("hash", hash).executeUpdate() > 0;
    }

    @Override
    public void deleteStale(User user, SecurityTokenType type) {
        entityManager.createQuery("DELETE FROM LoginToken t WHERE t.user = :user AND (t.expires <= :now OR t.type = :type)")
            .setParameter("user", entityManager.merge(user))
            .setParameter("now", Instant.now())
            .setParameter("type", type)
            .executeUpdate();
    }
}
```

To make every remember me of a user stop working, e.g. after a password change, call `forgetRememberMe(user)` of `SecurityAuthenticator`.
A session which is logged in already stays logged in.

OmniSecurity does this by the `@RememberMe` of Jakarta Security, and provides its `RememberMeIdentityStore`: the application must not have its own.
The cookie is `JREMEMBERMEID`, `HttpOnly`, and `Secure` on a secure request.
Behind a proxy which terminates TLS, configure the server to take the forwarded protocol, else the cookie goes out without `Secure`.
Jakarta Security offers no `SameSite` for it, so the default of the browser applies.

### Magic link

A magic link logs in without password: a link with a one-time token, which the application mails to the user.
Configure the absolute URL of the application by `baseURL`.
OmniSecurity builds the link from it, never from the request.
Use `https` in production, because the link logs in; `http` on a host which is not local logs a warning.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/", baseURL = "https://example.com")
public class ApplicationConfig {
}
```

Implement [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) to mail the link.

```java
@ApplicationScoped
public class Mailer implements SecurityMailer<User> {

    @Inject
    private MailService mailService; // Of the application.

    @Override
    public void sendMagicLink(User user, URI link) {
        mailService.send(user.getEmail(), "Your login link", link.toString());
    }
}
```

The `#{security}` bean sends it by `sendMagicLink(email)`.
It creates and mails the link in the background, on the default `ManagedExecutorService`, so that the response time does not tell whether an email is registered.
It shows the same message in both cases, configurable by `magicLinkSentMessage`.
When creating or mailing fails, it logs a warning.
In the background there is no request scope, so the mailer and the user and token stores must not need a `@RequestScoped` bean.
The background work runs in a transaction of its own, so call `sendMagicLink` only after the user is committed, e.g. not in the same transaction as a sign-up.
Each call mails the user and replaces the earlier link: throttle the calls per client and per email in the application.

```xml
<h:form id="magicLink">
    <h:inputText id="email" value="#{loginForm.email}" />
    <h:message for="email" />
    <h:commandButton id="sendMagicLink" value="Send login link" action="#{security.sendMagicLink(loginForm.email)}" />
</h:form>
<h:messages globalOnly="true" />
```

The `loginForm` validates the email itself, e.g. by `@NotBlank @Email` on its `email` property.
A message about its format tells nothing about whether the email is registered.

Without Faces, it is `sendMagicLink(email)` on the injected `SecurityAuthenticator`.
To mail it your own way instead, `createMagicLink(email)` of `SecurityAuthenticator` returns the link, or empty when no user has the email.
Then reply the same in both cases, and create and mail the link in the background yourself.

The link opens the `magicLinkPage`, by default the login page, with the token as request parameter `token`.
A button on that page logs in by it, so that a mail scanner which opens the link does not use it up.
On failure, `loginByMagicLink(token)` shows the login failed message.
It logs out a caller who is logged in already first, as the login by password does, also when the token is used up.
`getMagicLinkUser(token)` of the `#{security}` bean tells whom the link logs in, without using it up, or `null` when the link is used or expired.
So the page can tell a used link apart, and tell a caller who is logged in already as whom the link logs in.
On the example page below, a link which is used up between showing the page and clicking the button logs nobody in, and shows "used or expired".

```xml
<c:set var="linkUser" value="#{security.getMagicLinkUser(param.token)}" scope="request" />
<c:if test="#{empty linkUser}">
    <p>This login link is used or expired.</p>
</c:if>
<c:if test="#{not empty linkUser}">
    <h:form>
        <c:if test="#{not empty security.user}">
            <p>You are logged in as #{security.user.email}. Logging in logs you out first.</p>
        </c:if>
        <p>Log in as #{linkUser.email}?</p>
        <input type="hidden" name="token" value="#{param.token}" />
        <h:commandButton value="Login" action="#{security.loginByMagicLink(param.token)}" />
    </h:form>
</c:if>
<h:messages globalOnly="true" />
```

Here `c` is the namespace `jakarta.tags.core`.
When the page has a request parameter `token` of its own, configure another name by `magicLinkParameter`, e.g. `code`, and read `param.code` on the page.

Without Faces, it is `loginByMagicLinkAndRedirect(token)` or `loginByMagicLink(token)` on the injected `SecurityAuthenticator`, and `getMagicLinkUser(token)` returns an `Optional`.

With `magicLinkDirect = "true"`, opening the link logs in by itself, and redirects as the login does.
A caller who is logged in already is logged out first; with an invalid token, the page renders, and the caller stays logged in, unless the same link is used up at the same time.
This has two risks, which the button avoids.
A mail scanner which opens the link uses it up before the user does.
And one click on a link which an attacker sends, to the account of the attacker, logs the victim in as the attacker (login CSRF).

A link works once, and for 15 minutes by default: configure it by `magicLinkMaxAge`, from one minute to one day.
A new link replaces the earlier one of the user.
It logs in without remember me.
It needs a `SecurityTokenStore`, as remember me does: with a `baseURL` but no token store, the application fails to start.
The page which the link opens gets `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, so the token does not leak to another site or stay in a cache.
It also forbids any page, also of the application itself, to show it in a frame, so that the button cannot be clicked through a disguise.

## Server configuration

GlassFish, Payara and TomEE need no server change.
Open Liberty needs the feature `concurrent` for `sendMagicLink`, next to the features of the application.

WildFly checks the caller of a Jakarta Security login against its own Elytron security domain as well, which knows nothing about the users of the application.
The login then fails with `ELY01177: Authorization failed`.
Turn off `integrated-jaspi` with the WildFly CLI, and reload:

```
/subsystem=undertow/application-security-domain=other:write-attribute(name=integrated-jaspi, value=false)
reload
```

## License

[Apache License 2.0](LICENSE.txt)
