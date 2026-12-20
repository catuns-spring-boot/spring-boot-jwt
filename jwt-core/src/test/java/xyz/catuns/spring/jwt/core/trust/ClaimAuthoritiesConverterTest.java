package xyz.catuns.spring.jwt.core.trust;

import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class ClaimAuthoritiesConverterTest {

    private static Jwt jwt(String claim, Object value) {
        return Jwt.withTokenValue("t").header("alg", "none").claim(claim, value).build();
    }

    private static List<String> names(ClaimAuthoritiesConverter converter, Jwt jwt) {
        return converter.convert(jwt).stream().map(GrantedAuthority::getAuthority).toList();
    }

    @Test
    void list() {
        assertThat(names(ClaimAuthoritiesConverter.AUTHORITIES, jwt("authorities", List.of("ROLE_A", "ROLE_B"))))
                .containsExactly("ROLE_A", "ROLE_B");
    }

    @Test
    void spaceOrCommaSeparatedString_with1xTokens() {
        assertThat(names(ClaimAuthoritiesConverter.SCOPE, jwt("scope", "read write")))
                .containsExactly("SCOPE_read", "SCOPE_write");
        assertThat(names(ClaimAuthoritiesConverter.AUTHORITIES, jwt("authorities", "ROLE_A,ROLE_B")))
                .containsExactly("ROLE_A", "ROLE_B");
    }

    @Test
    void nestedClaim() {
        Jwt jwt = jwt("realm_access", Map.of("roles", List.of("admin")));
        assertThat(names(new ClaimAuthoritiesConverter("realm_access.roles", "ROLE_"), jwt))
                .containsExactly("ROLE_admin");
    }

    @Test
    void missingClaim_givesNoAuthorities() {
        assertThat(names(ClaimAuthoritiesConverter.SCOPE, jwt("other", "x"))).isEmpty();
        assertThat(names(new ClaimAuthoritiesConverter("a.b", ""), jwt("a", "not-an-object"))).isEmpty();
    }
}
