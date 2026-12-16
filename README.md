[![logo](https://raw.githubusercontent.com/omnifaces/omnisecurity/refs/heads/main/logo-96x96.png)](https://github.com/omnifaces/omnisecurity)

# OmniSecurity

Utilities which take the boilerplate out of [Jakarta Security](https://jakarta.ee/specifications/security/).

OmniSecurity builds on Jakarta Security and does not replace it.
The application keeps its own user and token entities and its own user service.
It lets them implement a few interfaces, and OmniSecurity does the rest: login by password, remember me, login by link, external login with Google, GitHub and others, password reset, email verification.

**Status: under development.**
Nothing has been released yet.
OmniSecurity 0.x for Java EE 7 was the precursor of [Soteria](https://github.com/eclipse-ee4j/soteria), the reference implementation of Jakarta Security.
Its core concepts were standardized as JSR 375, later Jakarta Security, and the code moved on as Soteria.
Its archived code is on the [`archive`](https://github.com/omnifaces/omnisecurity/tree/archive) branch.
