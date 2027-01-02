[![logo](https://raw.githubusercontent.com/omnifaces/omnisecurity/refs/heads/main/logo-96x96.png)](https://github.com/omnifaces/omnisecurity)

# OmniSecurity

Built-in login security best practices for Jakarta EE.

OmniSecurity builds on [Jakarta Security](https://jakarta.ee/specifications/security/) and does not replace it.
Your application keeps its own user entity and its own user service.
Let them implement two interfaces, and OmniSecurity does the rest of the login by password: the redirect to the login page, the return to the page which asked for login, the hashing of passwords, and the password change.
Implement six for its full potential: also sign-up, remember me, email verification, password reset, email change, magic links, account deletion, MFA and login by an OIDC/OAuth provider such as Google.

So your application needs no `HttpAuthenticationMechanism`, `IdentityStore`, `RememberMeIdentityStore`, nor `@OpenIdAuthenticationMechanismDefinition` of its own.
Nor does it need to reinvent the security measures around them, which are easy to forget or to get wrong:

- Passwords are hashed as OWASP advises, and their strength can be checked as NIST advises, see [Password hasher](docs/passwords.md#password-hasher) and [Password strength](docs/passwords.md#password-strength).
- Tokens of remember me and of links are stored only as a hash, and a link works only once, see [Remember me](docs/remember-me.md) and [Links by mail](docs/email-links.md#links-by-mail).
- Sign-up and the sending of links do not tell whether an email is registered, see [Sign-up](docs/sign-up.md).
- Attempts are limited per client, per email and per user, see [Rate limits](docs/rate-limits.md).
- A login changes the session ID, and a password change logs out the other sessions, see [Logged-in sessions](docs/sessions.md#logged-in-sessions).
- A user whose email was changed by somebody else can take the account back, see [Undo an email change](docs/email-links.md#undo-an-email-change).
- Posts and WebSocket handshakes from another site are refused, see [Cross-site requests](docs/cross-site-requests.md).

**Status: under development.**
Nothing has been released yet.
OmniSecurity 0.x for Java EE 7 was the precursor of [Soteria](https://github.com/eclipse-ee4j/soteria), the reference implementation of Jakarta Security.
Its core concepts were standardized as JSR 375, later Jakarta Security, and the code moved on as Soteria.
Its archived code is on the [`archive`](https://github.com/omnifaces/omnisecurity/tree/archive) branch.

## Contents

- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Features](#features)
- [What your application provides and uses](#what-your-application-provides-and-uses)
- [Documentation](#documentation)
- [License](#license)

## Requirements

- Java 17 or newer
- Jakarta EE 11 or newer (Jakarta Security 4.0)
- The OmniSecurity JAR in `WEB-INF/lib` of the web application, not in a shared library
- When `web.xml` has `<absolute-ordering>`: `<name>omnisecurity</name>` or `<others/>` in it
- On WildFly: one server setting, see [Server configuration](docs/servers.md)

## Quick start

This gives a Faces application with Jakarta Persistence a login by email and password.
Without Faces, see the servlet and REST examples in [Login](docs/login.md).

### 1. Configure

Put [`@SecurityConfig`](src/main/java/org/omnifaces/security/SecurityConfig.java) on one class of your application; every attribute has a default.

```java
@SecurityConfig(
    loginPage = "/login.xhtml",
    landingPage = "/user/index.xhtml",
    emailVerificationRequired = "false") // Only to start quickly, see "Email verification".
public class YourApplicationConfig {
}
```

Protect the pages which need a login in `web.xml`, and declare UTF-8:

```xml
<request-character-encoding>UTF-8</request-character-encoding>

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

See [Configuration](docs/configuration.md) for expressions such as `${config:some.key}` and a landing page by role, and [Server configuration](docs/servers.md) for production.

### 2. Let your user entity implement `SecurityUser`

The `@Override` methods are the ones of [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java) which OmniSecurity needs; the rest is your own entity.

```java
@Entity
@Table(name = "users")
public class YourUser implements SecurityUser {

    @Id
    @GeneratedValue
    private Long id;

    @Column(nullable = false, unique = true, length = 254)
    private String email;

    @Column(name = "email_verified", nullable = false)
    private boolean emailVerified;

    @Column(name = "password_hash")
    private String passwordHash;

    @ElementCollection(fetch = FetchType.EAGER)
    private Set<String> callerGroups = new HashSet<>();

    @Override
    public String getCallerUniqueId() {
        return String.valueOf(id);
    }

    @Override
    public String getEmail() {
        return email;
    }

    @Override
    public boolean isEmailVerified() {
        return emailVerified;
    }

    @Override
    public String getPasswordHash() {
        return passwordHash;
    }

    @Override
    public Set<String> getCallerGroups() {
        return callerGroups;
    }

    // Other getters and setters.
}
```

For production, keep the password hash in a table of its own, as the javadoc of [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java) shows, or on Hibernate annotate the entity with `@DynamicUpdate`, see [Persistence](docs/persistence.md).

### 3. Let your user service implement `SecurityUserStore`

Here too, the `@Override` methods are the ones of [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) which OmniSecurity calls.
The `create` method is your own, e.g. to add a first user; it shows how to hash the password.

```java
@ApplicationScoped
@Transactional
public class YourUserService implements SecurityUserStore<YourUser> {

    @PersistenceContext
    private EntityManager entityManager;

    @Inject
    private SecurityPasswords passwords;

    public void create(String email, String password) {
        var user = new YourUser();
        user.setEmail(SecurityUserStore.normalizeEmail(email));
        user.setPasswordHash(passwords.hash(password));
        entityManager.persist(user);
    }

    @Override
    public Optional<YourUser> findByCallerUniqueId(String callerUniqueId) {
        return Optional.ofNullable(entityManager.find(YourUser.class, Long.valueOf(callerUniqueId)));
    }

    @Override
    public Optional<YourUser> findByEmail(String email) {
        return entityManager.createQuery("SELECT u FROM YourUser u WHERE u.email = :email", YourUser.class)
            .setParameter("email", email)
            .getResultStream()
            .findFirst();
    }

    @Override
    public boolean replacePasswordHash(YourUser user, String currentHash, String newHash) {
        return entityManager.createQuery("UPDATE YourUser u SET u.passwordHash = :newHash WHERE u.id = :id AND u.passwordHash = :currentHash")
            .setParameter("newHash", newHash)
            .setParameter("id", user.getId())
            .setParameter("currentHash", currentHash)
            .executeUpdate() > 0;
    }
}
```

**Do not use `merge` in these methods**: it can undo a password change, see [Persistence](docs/persistence.md).

### 4. Create the login page

[`#{security}`](src/main/java/org/omnifaces/security/SecurityFacade.java) is a managed bean which OmniSecurity provides: it does the login and the logout, and gives the current user by `#{security.user}`.
When your application has a bean of that name already, rename it by e.g. `@SecurityConfig(beanName = "sec")`, and use `#{sec}` instead.

`yourLoginBacking` is a `@Named @RequestScoped` bean of your application with `email` and `password` properties.

`/login.xhtml`:

```xml
<f:view transient="true">
    <h:form>
        <h:inputText value="#{yourLoginBacking.email}" />
        <h:inputSecret value="#{yourLoginBacking.password}" />
        <h:commandButton value="Login" action="#{security.login(yourLoginBacking.email, yourLoginBacking.password)}">
            <f:ajax execute="@form" render=":messages" />
        </h:commandButton>
    </h:form>
    <h:messages id="messages" />
</f:view>
```

`/user/index.xhtml`:

```xml
<p>Hello #{security.user.email}</p>
<h:form>
    <h:commandButton value="Logout" action="#{security.logout}">
        <f:ajax />
    </h:commandButton>
</h:form>
```

A user who opens `/user/index.xhtml` now goes to the login page first, and returns after the login.

## Features

Each feature lists only what you need at least.
The linked page has the examples for Faces, servlets and REST, and explains the choices.

### Passwords

Passwords are hashed by PBKDF2 with 600,000 iterations, and an outdated hash is replaced at the next login.
Check the strength of a new password by [`@SecurePassword`](src/main/java/org/omnifaces/security/SecurePassword.java), next to `@NotNull`.
Change it by `#{security.changePassword(currentPassword, newPassword)}`.
Users with hashes of another system, such as bcrypt, keep their password by a [`SecurityLegacyPasswordHasher`](src/main/java/org/omnifaces/security/SecurityLegacyPasswordHasher.java) bean.

More: [Password hasher](docs/passwords.md#password-hasher), [Replace existing password hashes](docs/passwords.md#replace-existing-password-hashes), [Password change](docs/passwords.md#password-change), [Password strength](docs/passwords.md#password-strength).

### Sessions

There is nothing to configure: a change of the groups applies from the next request, and a password change logs out the other sessions.
When you block a user, let the `find` methods of your [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) and [`SecurityExternalLoginStore`](src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java) not return the user, commit that, and then call `revokeLogins(yourUser)` of [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java).

More: [Logged-in sessions](docs/sessions.md#logged-in-sessions), [Private pages and the back button](docs/sessions.md#private-pages-and-the-back-button), [Blocked users](docs/sessions.md#blocked-users).

### Remember me

Implement [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java) and [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java), as their javadocs show, and pass the value of a checkbox:

```xml
<h:selectBooleanCheckbox value="#{yourLoginBacking.rememberMe}" />
<h:commandButton value="Login" action="#{security.login(yourLoginBacking.email, yourLoginBacking.password, yourLoginBacking.rememberMe)}">
```

It lasts 30 days by default.

More: [Remember me](docs/remember-me.md).

### Links by mail

Email verification, password reset, email change, magic links and account deletion need a [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java), a [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) which mails them, and the URL of your application:

```java
@SecurityConfig(…, baseURL = "https://example.com")
```

Also implement the methods for the links which you use, as the javadocs show:

- Email verification, password reset and sign-up: `markEmailVerified` and `updatePasswordHash` of [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java).
- Email change: the email change methods of `SecurityUserStore`, `SecurityTokenStore`, [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java) and `SecurityMailer`, see [Email change](docs/email-links.md#email-change).
- Magic links: `sendMagicLink` of `SecurityMailer`.
- Account deletion: `deleteUser` of `SecurityUserStore` and `sendAccountDeletion` of `SecurityMailer`.

| Feature | Send the link | On the page of the link | Page |
|---|---|---|---|
| [Email verification](docs/email-links.md#email-verification) | `sendEmailVerification(email)` | `verifyEmail(token)` | `emailVerificationPage` |
| [Password reset](docs/email-links.md#password-reset) | `sendPasswordReset(email)` | `resetPassword(token, newPassword)` | `passwordResetPage` |
| [Email change](docs/email-links.md#email-change) | `sendEmailChange(currentPassword, newEmail)` | `changeEmail(token)` | `emailChangePage` |
| [Undo an email change](docs/email-links.md#undo-an-email-change) | goes to the old email by itself | `undoEmailChange(token, newPassword)` | `emailChangeUndoPage` |
| [Magic link](docs/email-links.md#magic-link) | `sendMagicLink(email)` | `loginByMagicLink(token)` | `magicLinkPage` |
| [Account deletion](docs/account-deletion.md) | `sendAccountDeletion(currentPassword)` | `deleteAccount(token)` | `accountDeletionPage` |

Each page is the `loginPage` by default, except the two of an email change and the one of an account deletion, which you must set.
The methods are the same on `#{security}` and on [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java).
The mailer also gets a [notice of a changed login](docs/email-links.md#notice-of-a-changed-login), so that a user knows of a change by somebody else.

More: [Links and notices by mail](docs/email-links.md), [Account deletion](docs/account-deletion.md).

### Sign-up

It needs the same as [Links by mail](#links-by-mail).
`signUp` hashes the password and mails the link which verifies the email; your application only stores the user:

```java
authenticator.signUp(yourForm.getEmail(), yourForm.getPassword(),
    (normalizedEmail, passwordHash) -> yourUserService.create(normalizedEmail, passwordHash, yourForm.getName()));
```

Do **not** call it within a transaction.

More: [Sign-up](docs/sign-up.md).

### Login by a provider

Google, GitHub, LinkedIn, Microsoft and Facebook need only a client ID and secret; any other OAuth 2.0 provider also needs its URLs.
Implement [`SecurityExternalLoginStore`](src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java), which links such a login to a user, and register `https://example.com/oauth/google` as redirect URI at the provider.
Implement `createUser` of `SecurityExternalLoginStore` too when new users may sign up by a provider.
Let existing users link one on an account page, see [Link and unlink a provider](docs/providers.md#link-and-unlink-a-provider).

```java
@SecurityConfig(…,
    baseURL = "https://example.com",
    oauthProviders = @SecurityOAuthProvider(
        type = GOOGLE,
        clientId = "${config:google.id}",
        clientSecret = "${config:google.secret}"))
```

```xml
<h:commandButton value="Login with Google" action="#{security.loginByProvider('google')}" />
```

More: [Login by a provider](docs/providers.md).

### MFA

A user can protect the login by the codes of an authenticator app, with recovery codes for a lost phone.
You can also require it.
It needs the MFA methods of [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java), [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) and [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java), a page to turn it on, a page which asks for the code, and a key:

```java
@SecurityConfig(…, mfaPage = "/mfa.xhtml", totpSecretKey = "${config:totp.key}")
```

The email of the user must be verified, also with `emailVerificationRequired = "false"`.

More: [MFA](docs/mfa.md).

### Passkeys and other checks of your own

When your application verified a user by itself, e.g. by a passkey, let OmniSecurity do the rest by `loginVerifiedUser(yourUser, rememberMe)` of [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java).

More: [Login by your own check](docs/login.md#login-by-your-own-check).

### Rate limits

Attempts are limited out of the box with sane defaults, e.g. 10 password logins per minute per email.
Each limit is configurable, e.g. by `@SecurityConfig(loginRateLimit = "5/PT1M")`.
Behind a reverse proxy, configure the server to take the IP address of the client from `X-Forwarded-For`, else all clients share one limit.
Let the proxy overwrite that header, not append to it, else a client can choose its own address.

More: [Rate limits](docs/rate-limits.md).

### Cross-site requests

A `POST` and the like from another site is refused out of the box.
Set `baseURL` to cover old browsers and WebSockets too, and allow other sites by `additionalAllowedOrigins`.
With `baseURL`, your application also needs a [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java), see [Links by mail](#links-by-mail).

More: [Cross-site requests](docs/cross-site-requests.md).

## What your application provides and uses

| Application | Uses | Purpose |
|---|---|---|
| Configuration class | [`@SecurityConfig`](src/main/java/org/omnifaces/security/SecurityConfig.java) | login, landing and logout pages, messages, login refresh, rate limits, remember me, email verification, password reset, email change, magic link, account deletion, provider and MFA settings; optional |
| User entity | [`SecurityUser`](src/main/java/org/omnifaces/security/SecurityUser.java) | caller unique ID (never changed and never reused, e.g. the primary key), groups, email, whether the email is verified, password hash; for MFA also the secret, whether it is required, and whether it may be set up at login |
| User service | [`SecurityUserStore`](src/main/java/org/omnifaces/security/SecurityUserStore.java) | find users by caller unique ID and by email, tell whether an email is in use, replace password hashes; for links by mail also mark emails verified, and set the password hash after a reset; for `sendEmailChange` also change the email; for `deleteAccount` also delete the user; for MFA also change the secret and the last used time step |
| Sign-up | [`SecurityUserCreator`](src/main/java/org/omnifaces/security/SecurityUserCreator.java) | store a new user, usually by a lambda; only for `signUp` |
| Password hash | [`SecurityPasswords`](src/main/java/org/omnifaces/security/SecurityPasswords.java) | hash a password to store; only when your application stores a password without `SecurityUserCreator` |
| Password hasher | [`SecurityPasswordHasher`](src/main/java/org/omnifaces/security/SecurityPasswordHasher.java) | fully optional: hash and verify passwords by another algorithm than the built-in PBKDF2 |
| Legacy password hasher | [`SecurityLegacyPasswordHasher`](src/main/java/org/omnifaces/security/SecurityLegacyPasswordHasher.java) | fully optional: verify the existing password hashes of another system or algorithm |
| Password strength | [`@SecurePassword`](src/main/java/org/omnifaces/security/SecurePassword.java) | Jakarta Validation of a password, based on [NIST SP 800-63B](https://pages.nist.gov/800-63-4/sp800-63b/authenticators/#passwordver); optional |
| Token entity | [`SecurityToken`](src/main/java/org/omnifaces/security/SecurityToken.java) | user and expiry of a stored token, for `sendEmailChange` also an email; only for remember me, email verification, password reset, email change, magic links, account deletion and MFA |
| Token service | [`SecurityTokenStore`](src/main/java/org/omnifaces/security/SecurityTokenStore.java) | persist, find, update and delete tokens by their hash; only for remember me, email verification, password reset, email change, magic links, account deletion and MFA |
| Mailer | [`SecurityMailer`](src/main/java/org/omnifaces/security/SecurityMailer.java) | mail email verification, password reset, email change, magic links and account deletion, and a [notice of a changed login](docs/email-links.md#notice-of-a-changed-login); only for `signUp`, `sendEmailVerification`, `sendPasswordReset`, `sendEmailChange`, `sendMagicLink` and `sendAccountDeletion`, and recommended for the notice |
| External login service | [`SecurityExternalLoginStore`](src/main/java/org/omnifaces/security/SecurityExternalLoginStore.java) | link logins by a provider to users, sign users up by one; only for login by a provider |
| Provider user finder | [`SecurityOAuthUserFinder`](src/main/java/org/omnifaces/security/SecurityOAuthUserFinder.java) | fully optional: read the user info of a provider which is no plain JSON object |
| Rate limiter | [`SecurityRateLimiter`](src/main/java/org/omnifaces/security/SecurityRateLimiter.java) | fully optional: count attempts in a store which every node of a cluster shares, else each node counts in memory |
| Faces pages | [`#{security}`](src/main/java/org/omnifaces/security/SecurityFacade.java) | log in and out, change the password, forget remember me, email verification, password reset, email change, magic links, account deletion, login by a provider, MFA, current user, messages; renamed by `@SecurityConfig(beanName)` |
| Without Faces | [`SecurityAuthenticator`](src/main/java/org/omnifaces/security/SecurityAuthenticator.java) | sign up, log in and out, change the password, remember me, email verification, password reset, email change, magic links, account deletion, login by a provider or by your own check, MFA; for servlets, REST and filters |

## Documentation

- [Configuration](docs/configuration.md): `@SecurityConfig`, expressions, protected pages and the development stage
- [Persistence](docs/persistence.md): Jakarta Persistence, Hibernate, EclipseLink and OpenJPA
- [Server configuration](docs/servers.md): UTF-8, secure cookies, Open Liberty, TomEE and WildFly
- [Login](docs/login.md): login, logout, the current user, and login by your own check such as passkeys
- [Passwords](docs/passwords.md): hashing, existing hashes of another system, password change and strength
- [Sessions](docs/sessions.md): what ends a session, the back button after logout, and blocked users
- [Remember me](docs/remember-me.md): the cookie, how long it lasts, and how to forget all devices
- [Links and notices by mail](docs/email-links.md): email verification, password reset, email change, magic links, and the notice of a changed login
- [Sign-up](docs/sign-up.md): store a new user and verify the email
- [Account deletion](docs/account-deletion.md): let a user delete the own account, confirmed by a link
- [Login by a provider](docs/providers.md): Google, GitHub, LinkedIn, Microsoft, Facebook and any other OAuth 2.0 provider
- [MFA](docs/mfa.md): authenticator app, recovery codes, and how to require MFA
- [Rate limits](docs/rate-limits.md): the limits, reverse proxies, clusters, and blocking a password after too many failures
- [Cross-site requests](docs/cross-site-requests.md): what is refused, and how to allow another site

## License

[Apache License 2.0](LICENSE.txt)
