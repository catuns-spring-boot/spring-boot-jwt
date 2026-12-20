package xyz.catuns.spring.jwt.core.trust;

import org.springframework.core.convert.converter.Converter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Collection;
import java.util.List;
import java.util.Map;

/**
 * Where common issuers put the authorities of a token. Scopes become {@code SCOPE_} authorities and
 * roles {@code ROLE_} authorities with every preset, so {@code hasAuthority("SCOPE_orders.read")} and
 * {@code hasRole("admin")} read the same whichever identity provider issued the token.
 */
public enum AuthoritiesPreset {

    /** OAuth2 scopes: {@code scope}, or {@code scp}, with {@code SCOPE_}. Spring Security's default. */
    SCOPE,

    /** Tokens from services that use this library: the {@code authorities} claim, as written. */
    AUTHORITIES,

    /**
     * Keycloak: realm roles ({@code realm_access.roles}) and, given a client id, that client's roles
     * ({@code resource_access.<client-id>.roles}) with {@code ROLE_}; scopes with {@code SCOPE_}.
     */
    KEYCLOAK,

    /**
     * Auth0: scopes, and the RBAC {@code permissions} claim, both with {@code SCOPE_}. Auth0 puts a
     * machine-to-machine token's permissions in {@code scope}, a user's in {@code permissions}: one
     * check covers both.
     */
    AUTH0,

    /**
     * Microsoft Entra ID: delegated scopes ({@code scp}) with {@code SCOPE_}, and app roles
     * ({@code roles}) with {@code ROLE_}. Entra's {@code sub} differs for each application; set the
     * principal claim to {@code oid} for the user's object id.
     */
    ENTRA;

    private static final ClaimAuthoritiesConverter SCP = new ClaimAuthoritiesConverter("scp", "SCOPE_");

    /**
     * The converter of this preset.
     *
     * @param clientId the Keycloak client whose roles to read; {@code null} for none. Only
     *                 {@link #KEYCLOAK} takes one.
     */
    public Converter<Jwt, Collection<GrantedAuthority>> converter(String clientId) {
        boolean hasClientId = clientId != null && !clientId.isBlank();
        if (hasClientId && this != KEYCLOAK) {
            throw new IllegalArgumentException("A client id is only read by the keycloak preset");
        }
        return switch (this) {
            case SCOPE -> CompositeAuthoritiesConverter.of(ClaimAuthoritiesConverter.SCOPE, SCP);
            case AUTHORITIES -> ClaimAuthoritiesConverter.AUTHORITIES;
            case KEYCLOAK -> hasClientId
                    ? CompositeAuthoritiesConverter.of(realmRoles(), clientRoles(clientId), ClaimAuthoritiesConverter.SCOPE)
                    : CompositeAuthoritiesConverter.of(realmRoles(), ClaimAuthoritiesConverter.SCOPE);
            case AUTH0 -> CompositeAuthoritiesConverter.of(ClaimAuthoritiesConverter.SCOPE,
                    new ClaimAuthoritiesConverter("permissions", "SCOPE_"));
            case ENTRA -> CompositeAuthoritiesConverter.of(SCP, new ClaimAuthoritiesConverter("roles", "ROLE_"));
        };
    }

    /** The converter of this preset, without a client id. */
    public Converter<Jwt, Collection<GrantedAuthority>> converter() {
        return converter(null);
    }

    private static ClaimAuthoritiesConverter realmRoles() {
        return new ClaimAuthoritiesConverter("realm_access.roles", "ROLE_");
    }

    /** Read member by member: a client id may contain dots. */
    private static Converter<Jwt, Collection<GrantedAuthority>> clientRoles(String clientId) {
        return jwt -> {
            Object client = jwt.getClaims().get("resource_access") instanceof Map<?, ?> access ? access.get(clientId) : null;
            Object roles = client instanceof Map<?, ?> map ? map.get("roles") : null;
            return roles == null ? List.of() : ClaimAuthoritiesConverter.authorities(roles, "ROLE_");
        };
    }
}
