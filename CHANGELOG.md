# Changelog

## [2.0.2](https://github.com/catuns-spring-boot/spring-boot-jwt/compare/v2.0.1...v2.0.2) (2026-12-29)


### Bug Fixes

* keep the default JWT chain when Actuator is present ([2a8363b](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/2a8363b4f7fffd34c0ea0ebee50b91b2fa8de13f))
* keep the default JWT chain when Actuator is present ([7e39f49](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/7e39f490fe6b7af26cf13812bd8184c451a54c2f)), closes [#24](https://github.com/catuns-spring-boot/spring-boot-jwt/issues/24)
* let health probes through the default BFF chain ([124b0a6](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/124b0a618a9ee3211a34e20461404f486df47bf3))
* let health probes through the default BFF chain ([2cae13b](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/2cae13b6ab0a21023564fcd1966212f0010786bd))

## [2.0.1](https://github.com/catuns-spring-boot/spring-boot-jwt/compare/v2.0.0...v2.0.1) (2026-12-20)

### Bug Fixes

* accept issuers that are names, not URLs: with `jwt.issuer` set to a name such as `${spring.application.name}`, every authenticated request failed with a 500 ([#22](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/22))

## [2.0.0](https://github.com/catuns-spring-boot/spring-boot-jwt/compare/v1.0.5...v2.0.0) (2026-12-20)

A redesign on Spring Boot 4.2: bearer token security for servlet applications and the services that call each other, on Spring Security 7's resource server. See [MIGRATION.md](https://github.com/catuns-spring-boot/spring-boot-jwt/blob/v2.0.0/MIGRATION.md) to upgrade from 1.x; applications on Spring Boot 3 stay on 1.0.x (branch `1.x`).

### ⚠ BREAKING CHANGES

* **Requirements:** Spring Boot 4.2, Spring Security 7, Java 21 and Jackson 3 (`tools.jackson`). Path patterns are matched by Spring Security 7's `PathPatternRequestMatcher` ([#9](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/9)).
* **Removed modules:** `jwt-domain` and `jwt-auth` are removed, with the JPA user entities (`UserEntity`, `RoleEntity`, `UserEntityRepository`) and `@EnableJwtSecurity(userEntityClass = ...)`. Load users with a `UserDetailsService` and add `jwt-login`, or log them in yourself ([#13](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/13)).
* **Removed token classes:** jjwt, `TokenProvider`, `SimpleTokenProvider`, `AuthTokenProvider`, `JwtMetadata`, the token generator filter, `JwtFilterConfigurer` and `JwtExceptionHandlingConfigurer` are removed. Issue tokens with `TokenIssuer`, and secure chains with `http.with(JwtSecurityConfigurer.jwt(), withDefaults())` ([#13](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/13)).
* **Properties:**
  * `jwt.secret` is now `jwt.keys.secret`.
  * `jwt.security.filter.*` is now `jwt.security.chain.*`.
  * `jwt.security.exception.include-message` is now `jwt.security.problem.include-message`, and defaults to `false`.
  * `jwt.security.validation.header-name` is now `jwt.security.bearer.header-name`.
  * `jwt.security.generation.*`, `jwt.entity.*` and `jwt.auth.*` are removed.
  * IDEs flag every removed property, with its replacement where there is one.
  * The properties classes are records in `xyz.catuns.spring.jwt.autoconfigure.properties`.
  * No Lombok ([#12](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/12), [#13](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/13)).
* **Tokens:**
  * `jwt.issuer` is required to issue tokens.
  * Tokens carry `aud`, and are rejected when it does not name this service.
  * `authorities` is a list.
  * `jwt.expiration` defaults to 1h (was 10h).
  * 1.x tokens are accepted only through a `jwt.trust.issuers` entry (see MIGRATION.md) ([#13](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/13)).
* **Responses:** 401 and 403 bodies are problem details (`application/problem+json`), without the exception message by default ([#13](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/13)).

### Features

* bearer token security on Spring Security's resource server ([#13](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/13)):
  * HMAC, RSA and EC keys with rotation
  * the JWK set endpoint
  * trusted issuers (`issuer-uri`, `jwk-set-uri`, `public-key`, `secret`) and audience checks
  * problem details
  * CORS, closed unless origins are set
* authorities presets for trusted issuers: `scope`, `authorities`, `keycloak`, `auth0`, `entra` ([#14](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/14))
* jwt-client for service-to-service calls: `JwtClients` with self-signed service tokens, OAuth2 client credentials and API keys, and HTTP service groups ([#15](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/15))
* API keys, stored as SHA-256 hashes, from properties or an `ApiKeyStore` ([#16](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/16))
* jwt-test for application tests: `TestTokens`, `TestIssuer`, `@WithJwt`, MockMvc post-processors ([#17](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/17))
* authentication events (audited by Actuator) and the Micrometer counter `jwt.authentication` ([#18](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/18))
* jwt-login for the service's own users ([#19](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/19)):
  * `/auth/token`, `/auth/refresh` and `/auth/logout`
  * refresh tokens that rotate; reusing one revokes its family
  * memory or JDBC stores
* jwt-bff, a backend for single-page applications ([#20](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/20)):
  * OAuth2 login with PKCE, and a session cookie
  * CSRF for SPAs
  * `/bff/user` and `/bff/logout` (OIDC logout)
  * relaying the user's token to downstream APIs
* documentation for 2.0: README and MIGRATION.md ([#21](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/21))

### Bug Fixes

* leave factor authorities (`FACTOR_PASSWORD`) out of issued tokens ([#21](https://github.com/catuns-spring-boot/spring-boot-jwt/pull/21))

## 1.0.5 (2026-12-17)


### Bug Fixes

* allow no cross-origin requests unless allowed-origins is set ([2b4f693](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/2b4f693fc12c27ace78e9897770ab80a892ddb01))
* **build:** publish clean POMs without processors, Lombok or ${revision} ([9e41bdb](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/9e41bdb8594c93211b9f99d0fddd99a0a8cd648c))
* expose the generated token headers to CORS clients ([ba4c847](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/ba4c8475567a7cc9a6c6fb72fc64bb2bc60a9e3c))
* fail at startup on a missing or short jwt.secret ([6f6479a](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/6f6479addb6983f30731ea267a9e873fbaa3f3c0))
* ignore Authorization headers that are not bearer tokens ([1e5222f](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/1e5222ff1c7d9eee60ce6ec051fea509195f6242))
* issue tokens only on the configured generation paths ([21da2d3](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/21da2d3903258cd49a43d40b9fbaf551601d621c))
* keep the application's own entities with @EnableJwtDomain ([4ff9a74](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/4ff9a74b6489bdbc25d08607d67d7375c7638d23))
* keep the JWT filter chain stateless ([c353f20](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/c353f20bda1f031dc7faecadfd3e9a6cb46717df))
* make jwt.enabled turn off the JWT auto-configuration ([33ee0f7](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/33ee0f73b68014af158e01638054958da64b0411))
* reject disabled, locked and expired accounts at login ([1f6d23f](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/1f6d23f25de649f9217a2932bbd0ee4e448475f7))
* reject tokens from another issuer ([505441f](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/505441f68115e16f33f0a4f9dcb782757ea7c26b))
* reject tokens without a subject in AuthTokenProvider ([f856c9b](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/f856c9be8b285422c1eb65eade49c500ac6cdfcc))
* report expired tokens as expired in isExpired ([dae709c](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/dae709ce0317faa64f9a34d00dc0cea09919b583))
* run the security and authentication configuration as auto-configurations ([0c9eecf](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/0c9eecfc7d758a7de3d61aee3a8d156a41316b7f))
* start with jwt.security.cors.enabled=false ([fe4a8cc](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/fe4a8ccab1afa360c4b92f8163ef41918dcf1050))
* validate each token once ([6b6052f](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/6b6052fbd88037ef5ea267d04ff411a0a00d0486))


### Continuous Integration

* automate releases with release-please ([66e6c2a](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/66e6c2a2b0a382aed6fb924f8ed167863de52ae7))
