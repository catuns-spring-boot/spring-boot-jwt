package xyz.catuns.spring.jwt.core.token;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.FactorGrantedAuthority;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * What a token is issued for.
 *
 * @param subject        the token's {@code sub}: a user name, or a service's id
 * @param authorities    authorities written into the {@code authorities} claim
 * @param audiences      the token's {@code aud}: the services it may be sent to; empty for the
 *                       issuer's own default
 * @param authentication the authentication it is issued for, if any
 */
public record TokenRequest(String subject, Set<String> authorities, List<String> audiences,
                           Authentication authentication) {

    public TokenRequest {
        if (subject == null || subject.isBlank()) {
            throw new IllegalArgumentException("A token needs a subject");
        }
        authorities = authorities == null ? Set.of() : Collections.unmodifiableSet(new LinkedHashSet<>(authorities));
        audiences = audiences == null ? List.of() : List.copyOf(audiences);
    }

    /**
     * A token for an authenticated user, with its authorities. Factor authorities, such as
     * {@code FACTOR_PASSWORD}, are left out: they describe this login, not the user, and would
     * otherwise satisfy factor rules wherever and for as long as the token is used.
     */
    public static TokenRequest of(Authentication authentication) {
        Set<String> authorities = new LinkedHashSet<>();
        for (GrantedAuthority authority : authentication.getAuthorities()) {
            if (authority.getAuthority() != null && !(authority instanceof FactorGrantedAuthority)) {
                authorities.add(authority.getAuthority());
            }
        }
        return new TokenRequest(authentication.getName(), authorities, List.of(), authentication);
    }

    /** A token for a subject with the given authorities, such as a service. */
    public static TokenRequest of(String subject, Collection<String> authorities) {
        return new TokenRequest(subject, authorities == null ? Set.of() : new LinkedHashSet<>(authorities),
                List.of(), null);
    }

    /** The same request, for the given audiences. */
    public TokenRequest withAudiences(Collection<String> audiences) {
        return new TokenRequest(subject, authorities, List.copyOf(audiences), authentication);
    }
}
