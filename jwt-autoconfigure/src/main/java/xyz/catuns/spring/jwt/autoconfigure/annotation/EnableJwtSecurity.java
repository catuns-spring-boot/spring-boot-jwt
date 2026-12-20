package xyz.catuns.spring.jwt.autoconfigure.annotation;

import org.springframework.context.annotation.Import;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Turns on bearer token security: problem details for 401 and 403, CORS, the issuer resolver, the
 * JWK set endpoint and, unless the application defines its own {@code SecurityFilterChain}, a
 * default chain. In an application's own chain, add {@code http.with(JwtSecurityConfigurer.jwt(),
 * Customizer.withDefaults())}.
 */
@Target(ElementType.TYPE)
@Retention(RetentionPolicy.RUNTIME)
@Documented
@Import(JwtSecurityMarkerConfiguration.class)
public @interface EnableJwtSecurity {
}
