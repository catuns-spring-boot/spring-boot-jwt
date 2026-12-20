package xyz.catuns.spring.jwt.test;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.security.test.context.support.WithSecurityContextFactory;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/** Makes the security context of {@link WithJwt}. */
public final class WithJwtSecurityContextFactory implements WithSecurityContextFactory<WithJwt> {

    @Override
    public SecurityContext createSecurityContext(WithJwt annotation) {
        Instant now = Instant.now();
        Jwt.Builder builder = Jwt.withTokenValue("with-jwt")
                .header("alg", "none")
                .issuer(annotation.issuer())
                .subject(annotation.value())
                .issuedAt(now)
                .expiresAt(now.plus(Duration.ofHours(1)))
                .claim(TokenIssuer.AUTHORITIES_CLAIM, List.of(annotation.authorities()));
        if (annotation.scopes().length > 0) {
            builder.claim("scope", String.join(" ", annotation.scopes()));
        }
        if (annotation.audiences().length > 0) {
            builder.audience(List.of(annotation.audiences()));
        }
        List<GrantedAuthority> authorities = new ArrayList<>();
        for (String authority : annotation.authorities()) {
            authorities.add(new SimpleGrantedAuthority(authority));
        }
        for (String scope : annotation.scopes()) {
            authorities.add(new SimpleGrantedAuthority("SCOPE_" + scope));
        }
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new JwtAuthenticationToken(builder.build(), authorities, annotation.value()));
        return context;
    }
}
