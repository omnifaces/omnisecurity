# Persistence

[← Back to README](../README.md#documentation)

- [Do not merge the user](#do-not-merge-the-user)
- [Hibernate](#hibernate)
- [EclipseLink](#eclipselink)
- [OpenJPA](#openjpa)

OmniSecurity never calls the database itself, so any persistence framework will do.
This page is for an application which uses Jakarta Persistence (JPA).

## Do not merge the user

**Note: when using Jakarta Persistence in [`SecurityUserStore`](../src/main/java/org/omnifaces/security/SecurityUserStore.java) methods, do not use `merge` to manage the user entity.**

The user which OmniSecurity passes to `SecurityUserStore` methods may be stale: a password reset changes the password hash and marks the email verified, at the same time, while they need to be updated separately.
`merge` would write the stale state back, and undo those changes.
Update only the asked column by the ID instead.
This is not specific to OmniSecurity, the same goes for the saves of your own application beyond `SecurityUserStore` methods.
When you keep the credentials in a separate table, as the javadoc of [`SecurityUser`](../src/main/java/org/omnifaces/security/SecurityUser.java) shows, an existing user may lack a row in it, e.g. one without a password.
Let `updatePasswordHash` and `createTotpSecret` of `SecurityUserStore` insert it, as its javadoc shows, and let `getPasswordHash` return `null` meanwhile.
When `updatePasswordHash` stores nothing, let it throw an exception, else a password reset reports success while the password is not changed.

## Hibernate

Hibernate by default writes all columns of a changed entity, so when you save e.g. a new name while the user changes the password, the save would write the old password hash back.
So keep the password hash and the MFA columns in a separate table, as the javadoc of `SecurityUser` shows: a save of the user does not write them.
It's recommended to annotate the user entity with Hibernate-specific `@DynamicUpdate`, so that it writes *only* the changed columns; else such a save can make an email unverified again which the user verified meanwhile.
With that annotation, the credential columns can also stay in your user table instead of a separate credentials table as seen in the Jakarta Persistence example in the javadoc of `SecurityUser`.

## EclipseLink

EclipseLink has a second-level cache, which may keep a user with an outdated collection, see [Required MFA and your own check](login.md#required-mfa-and-your-own-check) for an example.

## OpenJPA

OpenJPA, which TomEE has, needs a small change of the samples: see the javadoc of [`SecurityToken`](../src/main/java/org/omnifaces/security/SecurityToken.java) and [`SecurityTokenStore`](../src/main/java/org/omnifaces/security/SecurityTokenStore.java).

[← Back to README](../README.md#documentation)
