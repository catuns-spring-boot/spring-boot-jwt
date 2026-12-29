# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**spring-boot-jwt** is a Spring Boot 4.2 library for Java 21: bearer token security for servlet
applications and the services that call each other. It issues tokens (`TokenIssuer`, signed with an
HMAC secret or an RSA/EC key), publishes the public keys as a JWK set, and accepts tokens from
trusted issuers (this service, other services, identity providers) through Spring Security's
resource server, with problem details for 401/403. It builds on Spring Security 7's
`JwtEncoder`/`JwtDecoder`; there is no jjwt. Login is the application's job. It is core security
auto-configuration, published to Maven Central; there is no starter parent.

The Spring Boot 4 migration and 2.0 redesign follow `BOOT_4_MIGRATION_PLAN.md` (1.x on Boot 3.5, in
the `1.x` branch, with the JPA user entities; 2.0 on Boot 4.2, on `main`, without them).

## Common Commands

```bash
mvn clean install                    # Build, test and install every module (use clean: stale metadata otherwise)
mvn test -pl jwt-autoconfigure       # Tests of one module (install its dependencies first)
mvn test -Dtest=JwtSecurityTest#validToken_isAuthenticated
.github/scripts/verify-published-poms.sh   # After package: checks the POMs that get published
mvn verify -P release -DskipTests -Dgpg.skip -Dcentral.skipPublishing=true   # Release dry run
```

Run a suspected-bug test that is `@Disabled` with
`-Djunit.jupiter.conditions.deactivate=org.junit.*DisabledCondition`.

## Modules

```
spring-boot-jwt (root aggregator, not published)
├── jwt-dependencies          BOM, and the parent of the other modules
├── jwt-core                  JwtKeys, PemKeys, TokenIssuer, TrustedIssuer(s), AuthoritiesPreset,
│                             ApiKey/ApiKeyStore/ApiKeys (generate, SHA-256 hash)
├── jwt-security              JwtSecurityConfigurer (http.with DSL), problem details, JWK set endpoint,
│                             ApiKeyAuthentication (filter after the bearer filter), AuthenticationEvents
│                             and AuthenticationMetrics (optional Micrometer),
│                             TrustedIssuersAuthenticationManagerResolver
├── jwt-client                outgoing calls: ServiceTokenProvider/Interceptor (self-signed, per audience,
│                             cached), ClientCredentialsInterceptors (optional oauth2-client), JwtClients
├── jwt-login                 /auth/token, /auth/refresh, /auth/logout (LoginEndpointFilter via a
│                             JwtSecurityExtension), RefreshTokens (rotation, reuse revokes the family),
│                             stores in memory or JDBC (schema.sql), revocation by jti
├── jwt-bff                   BffSecurityConfigurer: oauth2Login (PKCE), session cookie, csrf.spa(),
│                             401/403 problems, GET /bff/user, POST /bff/logout (JSON, OIDC logout_url)
├── jwt-autoconfigure         auto-configuration, @EnableJwtSecurity
├── jwt-spring-boot-starter   the dependency applications add
└── jwt-test                  test scope for applications: TestTokens (bean, own TokenIssuer), TestIssuer
                              (stand-in IdP/service), @WithJwt, JwtRequestPostProcessors.bearer/apiKey
```

## Auto-configuration

- Listed in `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`:
  `JwtAutoConfiguration` (keys, `TokenIssuer`, `TrustedIssuers`), `JwtSecurityAutoConfiguration`,
  `JwtClientAutoConfiguration`, `JwtLoginAutoConfiguration` and `JwtBffAutoConfiguration`.
  `jwt.enabled=false` turns them all off.
- `JwtKeys` exists only when `jwt.keys.secret` or `jwt.keys.private-key` is set; `TokenIssuer` then
  needs `jwt.issuer`. A pure resource server sets only `jwt.trust.issuers`.
- `TrustedIssuers`: this service itself (audience `jwt.issuer`, `authorities` claim), each
  `jwt.trust.issuers` entry (audiences default to `jwt.issuer`), and the application's
  `TrustedIssuer` beans. Remote keys (`issuer-uri`, `jwk-set-uri`) are fetched on first use.
- Authorities: `jwt.trust.issuers[*].authorities.preset` (`scope`, the default, reads `scope` or
  `scp`; `authorities`; `keycloak` with an optional `client-id`; `auth0`; `entra`) or one `claim` with
  a `prefix`. Every preset maps scopes to `SCOPE_` and roles to `ROLE_`.
- Security is opt-in: `@EnableJwtSecurity` imports `JwtSecurityMarkerConfiguration`, whose marker
  bean `JwtSecurityAutoConfiguration` requires. It must stay a real auto-configuration (not
  `@Import`ed): its `@ConditionalOnMissingBean(SecurityFilterChain.class)` needs the application's
  beans registered first. It runs before `ServletWebSecurityAutoConfiguration` and, by name, Boot's
  resource server, OAuth2 client and management (Actuator) web security: each has a chain that would
  make this one back off. Ordering tests belong in jwt-test (`ActuatorTest`): the OAuth2 client
  module on jwt-autoconfigure's test classpath hides a missing entry.
- `JwtSecurityConfigurer.jwt()` is not a bean: one new instance per chain. It takes what is not set on
  it from beans (`TrustedIssuersAuthenticationManagerResolver`, the beans named
  `jwtAuthenticationEntryPoint`, `jwtAccessDeniedHandler`, `corsConfigurationSource`, and
  `JwkSetEndpoint`), so `http.with(JwtSecurityConfigurer.jwt(), withDefaults())` works in any chain.
- The chain is stateless: `JwtSecurityConfigurer.setBuilder` sets `STATELESS`, because `init()` is
  too late (the security context would be saved in an HTTP session).
- CORS: cross-origin requests are rejected unless `jwt.security.cors.allowed-origins` is set. The
  CORS source is conditional on the bean name `corsConfigurationSource` (Spring MVC's introspector
  is also a `CorsConfigurationSource`).
- The JWK set (`/.well-known/jwks.json`) is served by a filter before the bearer token filter, for
  RSA/EC keys only; an HMAC secret is never published.
- API keys: `jwt.security.api-keys.keys[*]` (name, SHA-256 `hash`, scopes) or an `ApiKeyStore` bean
  turns on `ApiKeyAuthentication`; the configurer adds its filter after the bearer token filter
  (a valid token wins; `withoutApiKeys()` per chain). Only hashes are stored and looked up; scopes
  become `SCOPE_`; unknown and expired keys fail alike. A key given as its own hash fails startup.
- Events: `AuthenticationEvents` wraps the issuer resolver's and API keys' managers (their
  `ProviderManager`s have no publisher) and publishes `JwtAuthenticationSuccessEvent`/
  `JwtAuthenticationFailureEvent` (Actuator audits them) with method, issuer and a bounded
  `AuthenticationFailureReason`. A failure's authentication is `RejectedCredentials` (`unknown`):
  a bearer token's name is the token. `AuthenticationMetrics` counts `jwt.authentication` when there
  is a `MeterRegistry`; tag values never come from a rejected credential.
- Extensions: `JwtSecurityExtension` beans add to every chain of the configurer
  (`withoutExtensions()` per chain); jwt-login adds its endpoint filter before the bearer filter.
- `TokenRequest.of(Authentication)` leaves out factor authorities (`FACTOR_PASSWORD`): they describe the login.
- Login (jwt-login on the classpath, not in the starter): needs `TokenIssuer` and a
  `UserDetailsService` (fails startup otherwise). Refresh tokens are random, stored as SHA-256,
  rotated on each use; a reused one revokes its family. Refresh reloads the account (status,
  authorities). Logout revokes the access token's `jti`: the self issuer gets the `RevokedTokens`
  bean. `jwt.login.store=auto` uses JDBC with a DataSource, memory otherwise (with a warning); the
  JDBC tables are checked at startup unless `jwt.login.jdbc.initialize-schema=true` creates them.
  Every rejected credential gets the same 401 detail; only a missing one differs.
- BFF (jwt-bff on the classpath and `spring.security.oauth2.client` registrations): its own chain
  `jwtBffSecurityFilterChain` (not stateless, CSRF on), before Boot's OAuth2 client web security and
  the JWT chain, which then backs off. Users' tokens are in their sessions
  (`HttpSessionOAuth2AuthorizedClientRepository`). `token-relay` clients send the logged-in user's
  access token, refreshed when needed; `JwtClientAutoConfiguration` runs after the BFF and Boot's
  OAuth2 client web security for that repository.
- `SecurityExceptionAdvice` answers `AuthenticationException`/`AccessDeniedException` thrown from
  controllers with the same 401/403, ahead of catch-all handlers.
- Clients: `jwt.client.registrations.<name>` builds `JwtClients`. `service-token` (the default)
  signs a token with `TokenIssuer`: `sub`=`iss`=`jwt.issuer`, `aud`=the callee's id, scopes in
  `scope`, 5 minutes, reused until a fifth (at most a minute) before expiry. `api-key` sends a fixed key
  in a header. `client-credentials` uses a `spring.security.oauth2.client` registration with a fixed principal (not the current user).
  HTTP service groups of the same name get the same interceptor. Startup fails naming the entry.
- Boot 4 is modular: `jwt-autoconfigure` depends on `spring-boot-security`. Problem details use
  Jackson 3 (`tools.jackson`).

## Properties

`jwt.*` (enabled, issuer, expiration, `keys.*`, `jwks.*`, `trust.*`) and `jwt.security.*`
(public-paths, `chain.*`, `cors.*`, `problem.*`, `bearer.*`, `api-keys.*`), `jwt.client.registrations.*`, `jwt.login.*` and `jwt.bff.*`. A missing or short secret, a bad PEM or
an incomplete trusted issuer fails startup naming the property. Every removed 1.x property is in
`additional-spring-configuration-metadata.json` at level `error`, with a replacement where there is
one. Fix wrong property names instead of adding aliases.

## Tests

- `ApplicationContextRunner`/`WebApplicationContextRunner` with MockMvc (`springSecurity()`).
  `JwtSecurityTest.RUNNER_CONFIGURATIONS` lists the auto-configurations a web app gets;
  `fullAutoConfiguration_securesTheApplication` checks the real imports file and ordering.
- `ExceptionHandlerOrderingTest` runs next to spring-boot-base 2.0.0's catch-all handler
  (test-scoped dependency): security failures must stay 401/403.
- `ServiceToServiceTest` starts two real servers: one trusts the other through its JWK set URL, and
  calls it through `JwtClients`. `JwtClientAutoConfigurationTest` uses a JDK `HttpServer` as the
  called service and the identity provider's token endpoint.
- `jwt-test` has its own test-only auto-configuration (`JwtTestAutoConfiguration`, `TestTokens`) and
  is tested as an application uses it: `@SpringBootTest` on `TestApplication`. A nested
  `@TestConfiguration` is not picked up with explicit `classes`: `@Import` it.
- jwt-login and H2 are on jwt-autoconfigure's test classpath: tests with the full
  auto-configuration and no users set `jwt.login.enabled=false`; `LoginTest` covers login.
- `BffTest`: spring-security-test's `csrf()` sends a masked `X-CSRF-TOKEN`, not what an SPA sends;
  use `xsrf(mvc)` (the `XSRF-TOKEN` cookie back as cookie and `X-XSRF-TOKEN`). `oidcLogin()` has its
  own registration unless given one.
- `LegacyTokenTest` checks MIGRATION.md's configuration for accepting 1.x tokens (jjwt HS256/384/512,
  comma-separated `authorities`, no `aud`): keep the two in step.
- Write a suspected bug as a `@Disabled` test, confirm it fails, then fix it in its own `fix:` commit.

## Documentation

`README.md` (2.0 usage, one section per feature) and `MIGRATION.md` (1.x to 2.0). Update them with
any change to properties, defaults or behaviour; check snippets against the code (method signatures,
property names).

## Build and publishing

- Versions use the CI-friendly `${revision}`, set once in `.mvn/maven.config`. Flatten resolves it;
  the BOM uses `dependencyManagement=interpolate` and `properties=remove`, which only resolves
  `${revision}` when it is a user property, so don't move it back into a POM.
- Annotation processors (configuration and autoconfigure processors) are in
  `maven-compiler-plugin` `annotationProcessorPaths` in `jwt-dependencies`. No Lombok (removed in 2.0).
  Never declare them as dependencies: consumers would inherit them.
- No `application.yaml`/`application.properties` in library jars.
- Maven Central is the only distribution, through the `release` profile
  (`central-publishing-maven-plugin` and gpg). A plain `mvn deploy` publishes nothing.
- `verify-published-poms.sh` runs in CI: Central metadata, no unresolved `${...}`, no processors
  or Lombok in published dependencies, no application config in jars.

## Releases

Releases are automated with release-please; don't deploy releases by hand.
- Use conventional commits (`fix:`, `feat:`, `feat!:`/`BREAKING CHANGE:`); they decide the next version.
- Every push to `main` publishes a SNAPSHOT and updates the `chore(release): publish X` PR.
  Merging that PR tags `vX`, creates the GitHub release and publishes X to Maven Central; that
  merge itself publishes no snapshot. Merge feature PRs before the release PR: it only releases
  what is on `main`.
- Force a version with a `Release-As: X.Y.Z` commit footer. Retry a failed publish with
  Actions -> Maven Central Publish -> Run workflow (version input).
- Snapshot version: the `revision` in `.mvn/maven.config` when it is ahead of the last release,
  otherwise the patch after the last release. To start a new line (the Spring Boot 4 migration),
  set `-Drevision=2.0.0-SNAPSHOT` there once.
- Release PRs are opened with `GITHUB_TOKEN`, so their CI waits for approval and shows as failed
  with 0 jobs once merged. This is harmless.
- Pull requests here are often merged within minutes: check a PR's state before pushing to its branch.
