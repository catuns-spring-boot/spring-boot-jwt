# Changelog

## [2.0.0](https://github.com/catuns-spring-boot/spring-boot-jwt/compare/v1.0.5...v2.0.0) (2026-12-20)


### ⚠ BREAKING CHANGES

* jwt-domain and jwt-auth are removed (the JPA user entities stay on 1.x; define a UserDetailsService). jjwt, TokenProvider, AuthTokenProvider, the token generator filter, JwtFilterConfigurer and JwtExceptionHandlingConfigurer are removed: issue tokens with TokenIssuer. jwt.secret is now jwt.keys.secret, and jwt.issuer is required to issue tokens. Tokens carry aud and are rejected when it does not name this service. jwt.expiration defaults to 1h. 401/403 bodies are problem details, without the exception message unless jwt.security.problem.include-message is set.
* JwtMetadata is replaced by TokenSettings (SimpleTokenProvider/AuthTokenProvider constructors, builder(settings), Builder.settings instead of jwtProperties). The properties classes moved to xyz.catuns.spring.jwt.autoconfigure.properties and are records (accessors such as cors().allowedOrigins(), lists instead of arrays). JwtAuthenticationEntryPoint, JwtAccessDeniedHandler and JwtExceptionHandlingConfigurer.settings take ErrorResponseSettings. JwtDomainProperties and jwt.entity.* are removed.
* requires Spring Boot 4.2. Applications on Spring Boot 3 stay on 1.0.x. JwtAuthenticationEntryPoint, JwtAccessDeniedHandler and JwtExceptionHandlingConfigurer take a Jackson 3 tools.jackson ObjectMapper. Path patterns (jwt.security.public-paths and others) are matched by Spring Security 7's PathPatternRequestMatcher.

### Features

* API keys ([2f3b6b4](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/2f3b6b4169c16792bc1f99cfd8de52e9b578a2db))
* API keys ([b95cbc5](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/b95cbc56b9b53706d6e8881e31c617c588f0be0c))
* authentication events and metrics ([4dbda0e](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/4dbda0e943e5e6df8a194fd29bc34658f3a4f7ba))
* authentication events and metrics ([1172472](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/1172472be1465e7a9b2e1bb8c4a941f01f05353a))
* authorities presets for trusted issuers ([6852dbd](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/6852dbd380113bdaf2ee26388bfd3d23465d742b))
* authorities presets for trusted issuers ([65fa758](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/65fa758fc5d1e42ced161f06154064fe47558e6b))
* bearer token security on Spring Security's resource server ([27e9c66](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/27e9c6667ef7f35a08a104d9bae07154adc605d9))
* jwt-bff, a backend for single-page applications ([3e4bf1c](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/3e4bf1ccf137e9fa8a0eadb93ee4ace55e0a253d))
* jwt-bff, a backend for single-page applications ([5bfc7d1](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/5bfc7d1ed9b62fea67ef648d0baefcde52e5ecd4))
* jwt-client for service-to-service calls ([368c474](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/368c47425203d37483ad8b965ae9758c0e7c4786))
* jwt-client for service-to-service calls ([7041568](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/7041568c7c8bf7e0b3f01505be6c412545bdbc1d))
* jwt-login for the service's own users ([c8f69c2](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/c8f69c2bc0865c5fea8e059ef2d933b28a9355bc))
* jwt-login for the service's own users ([566c484](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/566c484b1f8450374366fdf3c6de72a24dc569d0))
* jwt-test for application tests ([5b9db88](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/5b9db880d2f5bb443310144ead991ca0c46c5697))
* jwt-test for application tests ([f0d9918](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/f0d9918242d5d3a1d4a0b917da4121d0e58f6bc2))
* jwt.* configuration properties as records ([63e2f0e](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/63e2f0e9ab5bfcbc5dfeb45c5ac73de6a8c6e3af))
* upgrade to Spring Boot 4.2.0 ([74d1c8b](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/74d1c8b653c84d43514eef16af43d13568cece1d))


### Bug Fixes

* leave factor authorities out of issued tokens ([7eb3aed](https://github.com/catuns-spring-boot/spring-boot-jwt/commit/7eb3aed0ce8ce6a4d6097e8a8f9a0da2e98fa3d6))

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
