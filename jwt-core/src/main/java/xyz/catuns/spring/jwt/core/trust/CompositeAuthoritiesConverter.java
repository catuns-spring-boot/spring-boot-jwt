package xyz.catuns.spring.jwt.core.trust;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * The authorities of several converters together, in order, each authority once.
 *
 * @param converters the converters to ask, in order
 */
public record CompositeAuthoritiesConverter(List<Converter<Jwt, Collection<GrantedAuthority>>> converters)
        implements Converter<Jwt, Collection<GrantedAuthority>> {

    public CompositeAuthoritiesConverter {
        if (converters == null || converters.isEmpty()) {
            throw new IllegalArgumentException("At least one authorities converter is required");
        }
        converters = List.copyOf(converters);
    }

    @SafeVarargs
    public static CompositeAuthoritiesConverter of(Converter<Jwt, Collection<GrantedAuthority>>... converters) {
        return new CompositeAuthoritiesConverter(List.of(converters));
    }

    @Override
    public Collection<GrantedAuthority> convert(Jwt jwt) {
        Set<String> seen = new LinkedHashSet<>();
        List<GrantedAuthority> authorities = new ArrayList<>();
        for (Converter<Jwt, Collection<GrantedAuthority>> converter : converters) {
            Collection<GrantedAuthority> converted = converter.convert(jwt);
            if (converted == null) {
                continue;
            }
            for (GrantedAuthority authority : converted) {
                if (seen.add(authority.getAuthority())) {
                    authorities.add(authority);
                }
            }
        }
        return authorities;
    }
}
