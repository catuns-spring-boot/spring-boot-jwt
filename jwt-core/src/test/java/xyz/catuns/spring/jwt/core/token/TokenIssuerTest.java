package xyz.catuns.spring.jwt.core.token;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.security.core.authority.FactorGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidationException;
import org.springframework.security.oauth2.jwt.BadJwtException;
import xyz.catuns.spring.jwt.core.TestKeys;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.trust.ClaimAuthoritiesConverter;
import xyz.catuns.spring.jwt.core.trust.TrustedIssuer;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TokenIssuerTest {

    private static final String ORDERS = "https://orders.internal";

    private final KeyPair keyPair = TestKeys.rsa();
    private final JwtKeys keys = JwtKeys.keyPair(keyPair, null);
    private final TokenIssuer issuer = new TokenIssuer(keys, ORDERS, Duration.ofMinutes(5));

    private JwtDecoder decoder(List<String> audiences) {
        return TrustedIssuer.builder(ORDERS).keys(keys).audiences(audiences).build().decoder();
    }

    @Test
    void userToken_roundTrips() {
        JwtToken token = issuer.issue(new UsernamePasswordAuthenticationToken("alice", null,
                AuthorityUtils.createAuthorityList("ROLE_ADMIN", "orders:read")));

        Jwt jwt = decoder(List.of(ORDERS)).decode(token.value());
        assertThat(jwt.getSubject()).isEqualTo("alice");
        assertThat(jwt.getIssuer().toString()).isEqualTo(ORDERS);
        assertThat(jwt.getAudience()).containsExactly(ORDERS);
        assertThat(jwt.getId()).isNotBlank();
        assertThat(jwt.getHeaders()).containsEntry("kid", keys.keyId()).containsEntry("typ", "JWT");
        assertThat(jwt.getClaimAsStringList("authorities")).containsExactly("ROLE_ADMIN", "orders:read");
        assertThat(ClaimAuthoritiesConverter.AUTHORITIES.convert(jwt)).extracting(Object::toString)
                .containsExactly("ROLE_ADMIN", "orders:read");
        assertThat(Duration.between(token.issuedAt(), token.expiresAt())).isEqualTo(Duration.ofMinutes(5));
    }

    /**
     * Spring Security 7 adds a factor authority (FACTOR_PASSWORD) for how this login happened. It
     * describes the login, not the user: in a token it would satisfy factor rules for as long as
     * the token lives, and wherever the token is sent.
     */
    @Test
    void factorAuthorities_areNotWrittenIntoTokens() {
        List<GrantedAuthority> authorities = new ArrayList<>(AuthorityUtils.createAuthorityList("ROLE_ADMIN"));
        authorities.add(FactorGrantedAuthority.fromAuthority(FactorGrantedAuthority.PASSWORD_AUTHORITY));
        JwtToken token = issuer.issue(new UsernamePasswordAuthenticationToken("alice", null, authorities));

        assertThat(decoder(List.of(ORDERS)).decode(token.value()).getClaimAsStringList("authorities"))
                .containsExactly("ROLE_ADMIN");
    }

    @Test
    void tokenForAnotherService_isRejectedByAThirdOne() {
        JwtToken token = issuer.issue(TokenRequest.of("orders", List.of()).withAudiences(List.of("billing")));
        assertThat(decoder(List.of("billing")).decode(token.value()).getAudience()).containsExactly("billing");
        assertThatThrownBy(() -> decoder(List.of("shipping")).decode(token.value()))
                .isInstanceOf(JwtValidationException.class)
                .hasMessageContaining("not meant for this service");
    }

    @Test
    void expiredToken_isRejected() {
        TokenIssuer past = new TokenIssuer(keys, ORDERS, Duration.ofMinutes(1), List.of(),
                Clock.fixed(Instant.now().minus(Duration.ofHours(1)), ZoneOffset.UTC));
        JwtToken token = past.issue(TokenRequest.of("alice", List.of()));
        assertThatThrownBy(() -> decoder(List.of()).decode(token.value()))
                .isInstanceOf(JwtValidationException.class).hasMessageContaining("expired");
    }

    @Test
    void otherIssuer_isRejected() {
        JwtToken token = new TokenIssuer(keys, "https://evil.internal", Duration.ofMinutes(5))
                .issue(TokenRequest.of("alice", List.of()));
        assertThatThrownBy(() -> decoder(List.of()).decode(token.value()))
                .isInstanceOf(JwtValidationException.class).hasMessageContaining("iss");
    }

    @Test
    void otherKey_isRejected() {
        JwtToken token = new TokenIssuer(JwtKeys.keyPair(TestKeys.rsa(), keys.keyId()), ORDERS, Duration.ofMinutes(5))
                .issue(TokenRequest.of("alice", List.of()));
        assertThatThrownBy(() -> decoder(List.of()).decode(token.value())).isInstanceOf(BadJwtException.class);
    }

    @Test
    void previousKey_stillVerifies_whileKeysRotate() {
        JwtToken oldToken = issuer.issue(TokenRequest.of("alice", List.of()));
        JwtKeys rotated = JwtKeys.keyPair(TestKeys.rsa(), "next").withPreviousKey(keyPair.getPublic(), keys.keyId());
        JwtDecoder decoder = TrustedIssuer.builder(ORDERS).keys(rotated).build().decoder();
        assertThat(decoder.decode(oldToken.value()).getSubject()).isEqualTo("alice");
    }

    @Test
    void publicKeyOfAnotherService_verifiesItsTokens() {
        JwtDecoder decoder = TrustedIssuer.builder(ORDERS).publicKey(keyPair.getPublic()).build().decoder();
        assertThat(decoder.decode(issuer.issue(TokenRequest.of("alice", List.of())).value()).getSubject())
                .isEqualTo("alice");
    }

    @Test
    void ecKeys_roundTrip() {
        JwtKeys ec = JwtKeys.keyPair(TestKeys.ec("secp384r1"), null);
        JwtToken token = new TokenIssuer(ec, ORDERS, Duration.ofMinutes(5)).issue(TokenRequest.of("svc", List.of()));
        assertThat(TrustedIssuer.builder(ORDERS).keys(ec).build().decoder().decode(token.value()).getSubject())
                .isEqualTo("svc");
    }

    @Test
    void hmacSecret_roundTrips() {
        JwtKeys hmac = JwtKeys.secret(TestKeys.SECRET, null);
        JwtToken token = new TokenIssuer(hmac, ORDERS, Duration.ofMinutes(5)).issue(TokenRequest.of("bob", List.of()));
        assertThat(TrustedIssuer.builder(ORDERS).secret(TestKeys.SECRET).build().decoder().decode(token.value())
                .getSubject()).isEqualTo("bob");
    }

    /** A 1.x service (jjwt, HS512 for a 64-byte secret, no kid, comma-separated authorities). */
    @Test
    void tokenFrom1xService_isAccepted() throws Exception {
        String secret = "s".repeat(64);
        SignedJWT legacy = new SignedJWT(new JWSHeader(JWSAlgorithm.HS512), new JWTClaimsSet.Builder()
                .issuer("legacy").subject("carol").claim("authorities", "ROLE_A,ROLE_B")
                .issueTime(new Date()).expirationTime(new Date(System.currentTimeMillis() + 60_000)).build());
        legacy.sign(new MACSigner(secret.getBytes(StandardCharsets.UTF_8)));

        TrustedIssuer trusted = TrustedIssuer.builder("legacy").secret(secret)
                .authorities(ClaimAuthoritiesConverter.AUTHORITIES).build();
        Jwt jwt = trusted.decoder().decode(legacy.serialize());
        assertThat(trusted.authorities().convert(jwt)).extracting(Object::toString).containsExactly("ROLE_A", "ROLE_B");
    }

    @Test
    void customizersRunBeforeTheCallersChanges() {
        TokenIssuer customized = new TokenIssuer(keys, ORDERS, Duration.ofMinutes(5),
                List.of((claims, request) -> claims.claim("tenant", "acme").claim("plan", "free")), Clock.systemUTC());
        JwtToken token = customized.issue(TokenRequest.of("alice", List.of()), claims -> claims.claim("plan", "pro"));
        Jwt jwt = decoder(List.of()).decode(token.value());
        assertThat(jwt.getClaimAsString("tenant")).isEqualTo("acme");
        assertThat(jwt.getClaimAsString("plan")).isEqualTo("pro");
    }

    @Test
    void invalidSettings_areRejected() {
        assertThatThrownBy(() -> new TokenIssuer(keys, " ", Duration.ofMinutes(1))).hasMessageContaining("issuer id");
        assertThatThrownBy(() -> new TokenIssuer(keys, ORDERS, Duration.ZERO)).hasMessageContaining("positive");
        assertThatThrownBy(() -> TrustedIssuer.builder(ORDERS).build()).hasMessageContaining("needs one of");
        assertThatThrownBy(() -> TrustedIssuer.builder(ORDERS).secret(TestKeys.SECRET).jwkSetUri("http://x"))
                .hasMessageContaining("only one of");
    }

    @Test
    void remoteIssuer_isNotContactedAtStartup() {
        // Nothing listens there: building must not fail, only decoding
        TrustedIssuer remote = TrustedIssuer.builder("https://idp.invalid").jwkSetUri("http://127.0.0.1:1/jwks").build();
        assertThatThrownBy(() -> remote.decoder().decode(issuer.issue(TokenRequest.of("a", List.of())).value()))
                .isInstanceOf(Exception.class);
    }
}
