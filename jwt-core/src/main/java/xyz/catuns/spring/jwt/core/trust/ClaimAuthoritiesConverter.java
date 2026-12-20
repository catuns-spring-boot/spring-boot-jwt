package xyz.catuns.spring.jwt.core.trust;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads authorities from one claim of a token. The claim may be a list of strings, or a string of
 * names separated by spaces or commas. A dotted name reads a nested claim: {@code realm_access.roles}
 * is the {@code roles} member of the {@code realm_access} object. Each name gets the prefix, such as
 * {@code SCOPE_} or {@code ROLE_}.
 *
 * @param claim  the claim, or dotted path to a nested claim
 * @param prefix the prefix of each authority; empty for none
 */
public record ClaimAuthoritiesConverter(String claim, String prefix)
        implements Converter<Jwt, Collection<GrantedAuthority>> {

    /** Spring Security's default for OAuth2 tokens: the {@code scope} claim, with {@code SCOPE_}. */
    public static final ClaimAuthoritiesConverter SCOPE = new ClaimAuthoritiesConverter("scope", "SCOPE_");

    /** Tokens issued by this library: the {@code authorities} claim, as written. */
    public static final ClaimAuthoritiesConverter AUTHORITIES = new ClaimAuthoritiesConverter("authorities", "");

    public ClaimAuthoritiesConverter {
        if (claim == null || claim.isBlank()) {
            throw new IllegalArgumentException("An authorities claim is required");
        }
        prefix = prefix == null ? "" : prefix;
    }

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        return authorities(read(jwt.getClaims(), claim), prefix);
    }

    /** The authorities named by a claim value: a list of strings, or names separated by spaces or commas. */
    static List<GrantedAuthority> authorities(Object value, String prefix) {
        Set<String> names = new LinkedHashSet<>();
        if (value instanceof Collection<?> collection) {
            for (Object item : collection) {
                if (item != null) {
                    names.add(item.toString());
                }
            }
        } else if (value instanceof String string) {
            for (String name : string.split("[\\s,]+")) {
                if (!name.isEmpty()) {
                    names.add(name);
                }
            }
        }
        List<GrantedAuthority> authorities = new ArrayList<>(names.size());
        for (String name : names) {
            authorities.add(new SimpleGrantedAuthority(prefix + name));
        }
        return authorities;
    }

    private static Object read(Map<String, Object> claims, String path) {
        if (claims.containsKey(path)) {
            return claims.get(path);
        }
        Object current = claims;
        for (String part : path.split("\\.")) {
            if (!(current instanceof Map<?, ?> map)) {
                return null;
            }
            current = map.get(part);
        }
        return current;
    }
}
