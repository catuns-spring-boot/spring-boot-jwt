# Migrating from 1.x to 2.0

2.0 is a redesign on Spring Boot 4.2 and Spring Security 7's resource server. The coordinates
(`xyz.catuns.spring:jwt-*`), the `jwt.*` prefix and `@EnableJwtSecurity` stay. Most of the rest
changes.

Applications that stay on Spring Boot 3 keep using 1.0.x (branch `1.x`). It gets fixes, not
features.

## 1. Requirements

| | 1.x | 2.0 |
|---|---|---|
| Spring Boot | 3.5 | 4.2 |
| Spring Security | 6 | 7 |
| Java | 17 | 21 |
| Jackson | 2 (`com.fasterxml`) | 3 (`tools.jackson`) |
| JWT library | jjwt | Spring Security's `JwtEncoder`/`JwtDecoder` (nimbus) |

Upgrade the application to Spring Boot 4 first; see Spring Boot's own migration guide.

## 2. Dependencies

`jwt-domain` and `jwt-auth` are gone. Remove them, and import the BOM:

```xml
<dependency>
    <groupId>xyz.catuns.spring</groupId>
    <artifactId>jwt-dependencies</artifactId>
    <version>2.0.0</version>
    <type>pom</type>
    <scope>import</scope>
</dependency>
```

Keep `jwt-spring-boot-starter`. Add `jwt-login` if the application logged its users in with the
starter (step 4).

## 3. Properties

The 1.x properties are flagged in your IDE, at level `error`, with their replacements:

| 1.x | 2.0 |
|---|---|
| `jwt.secret` | `jwt.keys.secret` (or `jwt.keys.private-key`, so other services can verify) |
| `jwt.issuer` | stays; now required to issue tokens, and the audience tokens must name |
| `jwt.expiration` (default `10h`) | stays; the default is now `1h` |
| `jwt.security.filter.enabled` / `order` | `jwt.security.chain.enabled` / `order` |
| `jwt.security.exception.include-message` (default `true`) | `jwt.security.problem.include-message` (default `false`) |
| `jwt.security.validation.header-name` | `jwt.security.bearer.header-name` |
| `jwt.security.filter.validator`/`generator`/`exception-handler` | removed: one configurer does it all |
| `jwt.security.generation.*` | removed: no token generator filter; see step 4 |
| `jwt.security.exception.include-stack-trace` / `include-path` | removed: problem details always carry `instance`, never a stack trace |
| `jwt.entity.*`, `jwt.auth.*` | removed with the entities |

Minimal 2.0 configuration for a 1.x service:

```yaml
jwt:
  issuer: https://orders.example.com
  keys:
    secret: ${JWT_SECRET}
```

## 4. Users and login

The JPA entities (`UserEntity`, `RoleEntity`, `UserEntityRepository`, `@EnableJwtSecurity(userEntityClass
= ...)`) and the login filter that issued tokens on `/auth/login` are removed. Keep your entities as
your own classes: remove `extends UserEntity`/`RoleEntity`, and add the columns they inherited
(`username`, `password`, `enabled`, ...) to your classes. Then pick one of these:

**a) Your users and passwords, with `jwt-login`.** Add `jwt-login` and a `UserDetailsService`:

```java
@Bean
UserDetailsService users(UserRepository repository) {
    return username -> repository.findByUsername(username)
            .map(user -> User.withUsername(user.getUsername())
                    .password(user.getPassword())
                    .authorities(user.getRoles().stream().map(Role::getName).toArray(String[]::new))
                    .disabled(!user.isEnabled())
                    .build())
            .orElseThrow(() -> new UsernameNotFoundException(username));
}
```

What changes for clients:

| 1.x | 2.0 |
|---|---|
| the generation paths (`/login`, `/auth/**`) after authentication; the token in the `Authorization` and `X-Token-Expiration` response headers | `POST /auth/token` with JSON `{"username", "password"}`; the token in the JSON body (`access_token`, `expires_in`, `refresh_token`) |
| no refresh | `POST /auth/refresh` with `{"refresh_token"}` |
| no logout | `POST /auth/logout` |

If the passwords were stored as plain BCrypt hashes (`$2a$...`), define the `PasswordEncoder` you used
(`new BCryptPasswordEncoder()`). The default is Spring's delegating encoder, which expects
`{bcrypt}$2a$...`.

**b) Your own login endpoint.** Authenticate however you like, then issue the token:

```java
@PostMapping("/auth/login")
Map<String, Object> login(@RequestBody Credentials credentials) {
    Authentication user = authenticationManager.authenticate(
            UsernamePasswordAuthenticationToken.unauthenticated(credentials.username(), credentials.password()));
    JwtToken token = tokenIssuer.issue(user);
    return Map.of("access_token", token.value(), "expires_at", token.expiresAt());
}
```

**c) An identity provider** (Keycloak, Auth0, Entra ID). The service only accepts its tokens
(`jwt.trust.issuers`, see the README). With a browser front end, use `jwt-bff`.

## 5. Code

| 1.x | 2.0 |
|---|---|
| `TokenProvider`, `SimpleTokenProvider`, `AuthTokenProvider` | `TokenIssuer.issue(...)` to issue; validation is the resource server's |
| `JwtMetadata` / `TokenSettings` | `jwt.*` properties; `TokenRequest` per token |
| `JwtFilterConfigurer`, `JwtExceptionHandlingConfigurer` | `http.with(JwtSecurityConfigurer.jwt(), withDefaults())` |
| `JwtAuthenticationEntryPoint`, `JwtAccessDeniedHandler` | the beans `jwtAuthenticationEntryPoint` and `jwtAccessDeniedHandler` (problem details) |
| the authentication was a `UsernamePasswordAuthenticationToken` | it is a `JwtAuthenticationToken`; `@AuthenticationPrincipal Jwt jwt` |
| Lombok on the library's classes | none; properties are records (`cors().allowedOrigins()`) |

Your own `SecurityFilterChain` beans keep replacing the default chain. Add
`.with(JwtSecurityConfigurer.jwt(), Customizer.withDefaults())` to them.

## 6. Tokens

2.0 tokens differ, so a 2.0 service and a 1.x service don't accept each other's tokens without
configuration:
- **Claims:** they carry `iss` (`jwt.issuer`), `aud`, `jti`, and `authorities` as a list. 1.x tokens
  have no `aud`, and `authorities` is a comma-separated string.
- **Audience:** a token whose `aud` doesn't name the service is rejected.
- **Expiration:** the default is 1 hour.

While you move services one at a time, have the 2.0 service trust the 1.x one:

```yaml
jwt:
  trust:
    issuers:
      - issuer: https://legacy.example.com       # what the 1.x tokens carry as iss
        secret: ${LEGACY_JWT_SECRET}
        audiences: []                            # 1.x tokens have no aud
        authorities: { preset: authorities }
```

This works for 1.x secrets of every length (jjwt signed with HS256, HS384 or HS512, by the length of
the secret). A 2.0 service that issues tokens needs its own `jwt.issuer`, different from the 1.x one.
Without this entry, tokens issued before the upgrade stop working and users log in again.

## 7. Responses

401 and 403 bodies are problem details (`application/problem+json`): `type`, `title`, `status`,
`detail`, `instance` and `error`. The exception's message is only included when
`jwt.security.problem.include-message=true`. Update clients that parsed the 1.x error JSON.

Requests without credentials still get 401, and bearer token failures carry
`WWW-Authenticate: Bearer error="invalid_token"`.

## 8. Tests

Replace hand-built tokens with `jwt-test`:

```java
mvc.perform(get("/api/orders").with(bearer(testTokens.user("alice", "ROLE_ADMIN"))));
```

or `@WithJwt("alice")` for code without HTTP.
