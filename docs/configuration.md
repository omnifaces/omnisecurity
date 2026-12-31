# Configuration

[← Back to README](../README.md#documentation)

Configure OmniSecurity by [`@SecurityConfig`](../src/main/java/org/omnifaces/security/SecurityConfig.java) on one class of your application.
A second class with it fails the deployment.
Every attribute has a default, see its javadoc.
The default `loginPage` is `/login`.
In a Faces application, that reaches `/login.xhtml` only with extensionless URLs: by the context parameter `jakarta.faces.AUTOMATIC_EXTENSIONLESS_MAPPING`, or by [OmniFaces FacesViews](https://showcase.omnifaces.org/facesviews/ExtensionlessURLs).
Else configure it, as here:

```java
@SecurityConfig(
    loginPage = "/login.xhtml",
    landingPage = "/user/")
public class YourApplicationConfig {
}
```

The attributes take EL expressions too, e.g. a landing page by role.
Declare the role, by `<security-role>` in `web.xml` or by `@DeclareRoles`.

```java
@SecurityConfig(
    loginPage = "/login.xhtml",
    landingPage = "#{request.isUserInRole('ADMIN') ? '/admin/' : '/user/'}")
public class YourApplicationConfig {
}
```

Or let it depend on a property of your `SecurityUser` implementation, such as `isAdmin()`.
That needs no declared role, and it works without Faces too.

```java
@SecurityConfig(
    loginPage = "/login.xhtml",
    landingPage = "#{security.user.admin ? '/admin/' : '/user/'}")
public class YourApplicationConfig {
}
```

Every string attribute takes these expressions:

- `${config:some.key}`: MicroProfile Config, when the server provides it
- `${env:SOME_VARIABLE}`: an environment variable
- `${sys:some.property}`: a system property
- `${bean.property}`: EL by the CDI beans of your application
- `#{bean.property}`: EL, evaluated on every use, so it can follow the request; within a Faces request it can name a resource bundle, e.g. `#{i18n.loginFailed}`

A `${...}` expression is resolved once, at the latest when your application starts, and cached in application scope, so a missing value fails the deployment.
Use `#{...}` to evaluate it on every access instead.
Only `@SecurityConfig(beanName)` and `@SecurityConfig(oauthCallbackPath)` do not support all of these.
`beanName` supports neither `${bean.property}` nor `#{bean.property}`, because CDI needs the name before any bean exists.
`oauthCallbackPath` does not support `#{bean.property}`, because the redirect URI must be the same in each request to the provider and in its registration there.

OmniSecurity only calls the interfaces which your application implements, and never the database, so implement them by the persistence framework of your choice: Jakarta Persistence (JPA) is not required.
Their javadocs use Jakarta Persistence as an example.

Let your user entity implement [`SecurityUser`](../src/main/java/org/omnifaces/security/SecurityUser.java); its javadoc shows the recommended tables and example Jakarta Persistence entities.
Provide a custom implementation of [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) as a CDI bean so OmniSecurity can find users, change their password hashes and emails, and mark their emails verified; its javadoc shows the recommended Jakarta Persistence based implementation.

When you use Jakarta Persistence, read [Persistence](persistence.md) first: `merge` can undo a password change.

Protect pages the usual way, e.g. in `web.xml`.
A request for a protected page then goes to the `@SecurityConfig(loginPage)`.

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

## Development stage

Some mistakes in how your application calls OmniSecurity throw an exception during development, so that you notice them, and only log a warning in production, so that your users can go on.
OmniSecurity takes it that your application is under development in one of these cases:

- the context parameter `jakarta.faces.PROJECT_STAGE` in `web.xml` is `Development`, also when your application does not use Faces
- that parameter is not set, and the host of `@SecurityConfig(baseURL)` is your own machine, such as `http://localhost:8080/app`

A private network address does not count, and neither does a `baseURL` with a `#{...}` expression.
OmniSecurity never looks at the host of the request for this: behind a reverse proxy, that may be `localhost` in production too.

[← Back to README](../README.md#documentation)
