package xyz.catuns.spring.jwt.core.trust;

import org.junit.jupiter.api.Test;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Collection;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class AuthoritiesPresetTest {

    private static List<String> names(Converter<Jwt, Collection<GrantedAuthority>> converter, Map<String, Object> claims) {
        Jwt jwt = Jwt.withTokenValue("t").header("alg", "none").claims(c -> c.putAll(claims)).build();
        return converter.convert(jwt).stream().map(GrantedAuthority::getAuthority).toList();
    }

    @Test
    void scope_readsScopeAndScp() {
        assertThat(names(AuthoritiesPreset.SCOPE.converter(), Map.of("scope", "orders.read")))
                .containsExactly("SCOPE_orders.read");
        assertThat(names(AuthoritiesPreset.SCOPE.converter(), Map.of("scp", List.of("orders.read"))))
                .containsExactly("SCOPE_orders.read");
    }

    @Test
    void authorities_asWritten() {
        assertThat(names(AuthoritiesPreset.AUTHORITIES.converter(), Map.of("authorities", List.of("ROLE_A", "orders:read"))))
                .containsExactly("ROLE_A", "orders:read");
    }

    @Test
    void keycloak_realmRolesClientRolesAndScopes() {
        Map<String, Object> claims = Map.of(
                "realm_access", Map.of("roles", List.of("admin")),
                "resource_access", Map.of(
                        "orders.api", Map.of("roles", List.of("refund")),
                        "billing", Map.of("roles", List.of("invoice"))),
                "scope", "openid profile");
        assertThat(names(AuthoritiesPreset.KEYCLOAK.converter("orders.api"), claims))
                .containsExactly("ROLE_admin", "ROLE_refund", "SCOPE_openid", "SCOPE_profile");
        assertThat(names(AuthoritiesPreset.KEYCLOAK.converter(), claims))
                .containsExactly("ROLE_admin", "SCOPE_openid", "SCOPE_profile");
    }

    @Test
    void keycloak_missingClaims_noAuthorities() {
        assertThat(names(AuthoritiesPreset.KEYCLOAK.converter("orders"), Map.of("sub", "alice"))).isEmpty();
        assertThat(names(AuthoritiesPreset.KEYCLOAK.converter("orders"), Map.of("resource_access", "nonsense"))).isEmpty();
    }

    @Test
    void auth0_scopesAndPermissionsAsOneCheck() {
        assertThat(names(AuthoritiesPreset.AUTH0.converter(),
                Map.of("scope", "read:orders", "permissions", List.of("read:orders", "write:orders"))))
                .containsExactly("SCOPE_read:orders", "SCOPE_write:orders");
    }

    @Test
    void entra_scpAndAppRoles() {
        assertThat(names(AuthoritiesPreset.ENTRA.converter(),
                Map.of("scp", "Orders.Read", "roles", List.of("Orders.Admin"))))
                .containsExactly("SCOPE_Orders.Read", "ROLE_Orders.Admin");
    }

    @Test
    void clientId_onlyForKeycloak() {
        assertThatThrownBy(() -> AuthoritiesPreset.ENTRA.converter("orders"))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("keycloak");
    }

    @Test
    void composite_keepsOrderAndDropsDuplicates() {
        var converter = CompositeAuthoritiesConverter.of(new ClaimAuthoritiesConverter("a", "X_"),
                new ClaimAuthoritiesConverter("b", "X_"));
        assertThat(names(converter, Map.of("a", "one two", "b", "two three"))).containsExactly("X_one", "X_two", "X_three");
    }
}
