package xyz.catuns.spring.jwt.test;

import org.springframework.security.test.context.support.WithSecurityContext;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Inherited;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * Runs a test as the caller of a token: a {@code JwtAuthenticationToken} in the security context,
 * without a signed token or a request. For services and {@code @PreAuthorize} methods; to test the
 * filter chain, send a real token from {@link TestTokens}.
 * <pre>{@code
 * @Test
 * @WithJwt(value = "alice", authorities = "ROLE_ADMIN", scopes = "orders.read")
 * void adminsCanRefund() { ... }
 * }</pre>
 */
@Target({ElementType.METHOD, ElementType.TYPE})
@Retention(RetentionPolicy.RUNTIME)
@Inherited
@Documented
@WithSecurityContext(factory = WithJwtSecurityContextFactory.class)
public @interface WithJwt {

    /** The subject, the name of the authentication. */
    String value() default "user";

    /** Authorities as they are, such as {@code ROLE_ADMIN}; also the token's {@code authorities} claim. */
    String[] authorities() default {};

    /** Scopes, as {@code SCOPE_} authorities and the token's {@code scope} claim. */
    String[] scopes() default {};

    /** The token's {@code iss}. */
    String issuer() default "https://issuer.test";

    /** The token's {@code aud}; empty for none. */
    String[] audiences() default {};
}
