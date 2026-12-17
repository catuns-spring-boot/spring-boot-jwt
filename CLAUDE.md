# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**spring-boot-jwt** is a Spring Boot 4.2 library for Java 21 that adds stateless JWT authentication
to servlet applications: a token provider (jjwt), a Spring Security filter chain with token
validation and generation filters, JSON 401/403 responses, and optional JPA user/role base entities.
It is core security auto-configuration, published to Maven Central; there is no starter parent.

The Spring Boot 4 migration follows `BOOT_4_MIGRATION_PLAN.md` (1.x on Boot 3.5, in the `1.x` branch; 2.0 on Boot 4.2, on `main`).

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
├── jwt-core                  TokenProvider, SimpleTokenProvider, JwtMetadata (jwt.* base properties)
├── jwt-domain                @MappedSuperclass UserEntity/RoleEntity/TokenEntity, repositories
├── jwt-auth                  AuthTokenProvider, UsernamePwdAuthenticationProvider, UserEntityService
├── jwt-security              filters, JwtSecurityConfigurer (http.with DSL), entry point, handlers
├── jwt-autoconfigure         auto-configuration, @EnableJwtSecurity, @EnableJwtDomain
└── jwt-spring-boot-starter   the dependency applications add
```

## Auto-configuration

- Listed in `META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports`:
  `JwtAutoConfiguration` (token provider), `JwtExceptionHandlers`, `JwtSecurityAutoConfiguration`,
  `JwtAuthenticationAutoConfiguration`. `jwt.enabled=false` turns them all off.
- The security and authentication ones are opt-in: `@EnableJwtSecurity` imports
  `JwtSecurityMarkerConfiguration`, whose marker bean they require. They must stay real
  auto-configurations (not `@Import`ed): their `@ConditionalOnBean`/`@ConditionalOnMissingBean`
  need the application's beans and JPA repositories to be registered first.
- The JWT chain backs off when the application defines any `SecurityFilterChain`, like Boot's
  default chain. It runs before `ServletWebSecurityAutoConfiguration` (Boot 4's default chain and
  `@EnableWebSecurity`); authentication runs after `SecurityAutoConfiguration` and
  `DataJpaRepositoriesAutoConfiguration` (by name: data-jpa stays the application's choice), before
  `UserDetailsServiceAutoConfiguration`.
- Boot 4 is modular: `jwt-autoconfigure` depends on `spring-boot-security` and
  `spring-boot-persistence` (`EntityScanPackages`). Error responses use Jackson 3
  (`tools.jackson`); jjwt uses `jjwt-gson`, because `jjwt-jackson` needs Jackson 2.
- The chain is stateless: `JwtSecurityConfigurer.setBuilder` sets `STATELESS`, because `init()` is
  too late (the security context would be saved in an HTTP session).
- CORS: no cross-origin access unless `jwt.security.cors.allowed-origins` is set. The CORS source is
  conditional on the bean name `corsConfigurationSource` (Spring MVC's introspector is also a
  `CorsConfigurationSource`).
- `@EnableJwtDomain` registers entity scan packages; it also registers the annotated class's
  package, or the application's own entities would stop being found.

## Properties

`jwt.*` (secret, issuer, expiration, enabled), `jwt.security.*`, `jwt.auth.*`. `jwt.secret` must be
at least 256 bits; a missing or short one fails startup with `Invalid jwt.secret`.
`jwt.entity.*` does nothing and is deprecated in `additional-spring-configuration-metadata.json`.
Fix wrong property names instead of adding aliases.

## Tests

- `ApplicationContextRunner`/`WebApplicationContextRunner` with MockMvc (`springSecurity()`).
  `JwtSecurityTest.RUNNER_CONFIGURATIONS` lists the auto-configurations a web app gets;
  `fullAutoConfiguration_securesTheApplication` checks the real imports file and ordering.
- `ExceptionHandlerOrderingTest` runs next to spring-boot-base 2.0.0's catch-all handler
  (test-scoped dependency): token failures must stay 401.
- Write a suspected bug as a `@Disabled` test, confirm it fails, then fix it in its own `fix:` commit.

## Build and publishing

- Versions use the CI-friendly `${revision}`, set once in `.mvn/maven.config`. Flatten resolves it;
  the BOM uses `dependencyManagement=interpolate` and `properties=remove`, which only resolves
  `${revision}` when it is a user property, so don't move it back into a POM.
- Annotation processors (Lombok, configuration and autoconfigure processors) are in
  `maven-compiler-plugin` `annotationProcessorPaths` in `jwt-dependencies`; Lombok is `provided`.
  Never declare them as dependencies: consumers would inherit them.
- No `application.yaml`/`application.properties` in library jars.
- Maven Central is the only distribution, through the `release` profile
  (`central-publishing-maven-plugin` and gpg). A plain `mvn deploy` publishes nothing.
- `verify-published-poms.sh` runs in CI: Central metadata, no unresolved `${...}`, no processors
  or non-provided Lombok in published dependencies, no application config in jars.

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
