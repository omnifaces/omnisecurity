# OmniSecurity

Utilities which take the boilerplate out of [Jakarta Security](https://jakarta.ee/specifications/security/).

OmniSecurity builds on Jakarta Security and does not replace it.
The application keeps its own user entity and its own user service.
It lets them implement two interfaces, and OmniSecurity does the rest of the login by password: the redirect to the login page, the return to the page which asked for login, and the hashing of passwords.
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

| Application | Implements | Purpose |
|---|---|---|
| User entity | `SecurityUser` | caller name (unique; the email by default, override it, together with `SecurityUserStore#findByCallerName`, for a name which survives an email change), groups, email, password hash |
| User service | `SecurityUserStore` | find users, change password hashes |
| Password hasher | `SecurityPasswordHasher` | hash and verify passwords by another algorithm than the built-in PBKDF2; optional |
| Token entity | `SecurityToken` | user of a stored token; only for remember me |
| Token service | `SecurityTokenStore` | persist, find and delete tokens by their hash; only for remember me |

To store a password, e.g. on sign-up, inject `SecurityPasswords` and store `hash(password)` as the password hash.

## Usage

Configure OmniSecurity on one class of the application.
Every attribute has a default, see the javadoc of `SecurityConfig`.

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

Let your user entity implement `SecurityUser`; its javadoc shows the recommended table and JPA entity.
Let your user service implement `SecurityUserStore` so OmniSecurity can find users and change their password hashes.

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

To give the bean another name, e.g. because the application has a `security` bean of its own, set `beanName`.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/", beanName = "sec")
public class ApplicationConfig {
}
```

Then use `#{sec.…}` instead of `#{security.…}`, e.g. `#{sec.user.email}`.

Without Faces, e.g. in a servlet, inject `SecurityAuthenticator`.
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

Without Faces, it is `loginAndRedirect(email, password, rememberMe)` or `login(email, password, rememberMe)`.

OmniSecurity then sets a cookie with a random token, and stores the hash of the token by the `SecurityTokenStore` of the application.
When the session expired, the cookie logs in again.
Logout deletes the token and the cookie.
A login with remember me lasts 30 days by default.
Configure it by `rememberMeMaxAge`, as `java.time.Duration` takes it, e.g. 14 days.

```java
@SecurityConfig(loginPage = "/login.xhtml", landingPage = "/user/", rememberMeMaxAge = "P14D")
public class ApplicationConfig {
}
```

Let your token entity implement `SecurityToken`; its javadoc shows the recommended table and JPA entity.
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
    public void delete(String hash) {
        entityManager.createQuery("DELETE FROM LoginToken t WHERE t.hash = :hash").setParameter("hash", hash).executeUpdate();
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

## Server configuration

GlassFish, Payara, Open Liberty and TomEE need no server change.

WildFly checks the caller of a Jakarta Security login against its own Elytron security domain as well, which knows nothing about the users of the application.
The login then fails with `ELY01177: Authorization failed`.
Turn off `integrated-jaspi` with the WildFly CLI, and reload:

```
/subsystem=undertow/application-security-domain=other:write-attribute(name=integrated-jaspi, value=false)
reload
```

## License

[Apache License 2.0](LICENSE.txt)
