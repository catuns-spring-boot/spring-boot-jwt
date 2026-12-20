package xyz.catuns.spring.jwt.client;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import xyz.catuns.spring.jwt.core.key.JwtKeys;
import xyz.catuns.spring.jwt.core.token.JwtToken;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ServiceTokenProviderTest {

    static final String SECRET = "test-secret-key-at-least-32-bytes-long!!";
    static final String ORDERS = "https://orders.internal";
    static final String BILLING = "https://billing.internal";

    /** A clock the test moves forward. */
    static final class MutableClock extends Clock {
        Instant now = Instant.parse("2026-12-20T10:00:00Z");

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private final JwtKeys keys = JwtKeys.secret(SECRET, null);
    private final MutableClock clock = new MutableClock();
    private final TokenIssuer orders = new TokenIssuer(keys, ORDERS, Duration.ofHours(1), List.of(), clock);

    /** Decodes without checking the time: the test clock is not the decoder's. */
    private Jwt decode(JwtToken token) {
        JwtDecoder decoder = keys.decoder();
        ((NimbusJwtDecoder) decoder).setJwtValidator(jwt -> OAuth2TokenValidatorResult.success());
        return decoder.decode(token.value());
    }

    @Test
    void token_isForTheCalledServiceOnly() {
        ServiceTokenProvider provider = new ServiceTokenProvider(orders, BILLING, List.of("invoices.read", "invoices.write"),
                ServiceTokenProvider.DEFAULT_EXPIRATION, clock);
        Jwt jwt = decode(provider.token());
        assertThat(jwt.getIssuer().toString()).isEqualTo(ORDERS);
        assertThat(jwt.getSubject()).isEqualTo(ORDERS);
        assertThat(jwt.getAudience()).containsExactly(BILLING);
        assertThat(jwt.getClaimAsString("scope")).isEqualTo("invoices.read invoices.write");
        assertThat(jwt.hasClaim(TokenIssuer.AUTHORITIES_CLAIM)).isFalse();
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofMinutes(5));
    }

    @Test
    void noScopes_noScopeClaim() {
        Jwt jwt = decode(new ServiceTokenProvider(orders, BILLING, List.of(), Duration.ofMinutes(5), clock).token());
        assertThat(jwt.hasClaim("scope")).isFalse();
    }

    @Test
    void token_isReusedUntilShortlyBeforeItExpires() {
        ServiceTokenProvider provider = new ServiceTokenProvider(orders, BILLING, List.of(), Duration.ofMinutes(5), clock);
        JwtToken first = provider.token();
        clock.now = clock.now.plus(Duration.ofMinutes(3).plusSeconds(59));
        assertThat(provider.token()).isSameAs(first);
        clock.now = clock.now.plusSeconds(1);  // one minute left
        JwtToken second = provider.token();
        assertThat(second).isNotSameAs(first);
        assertThat(second.expiresAt()).isEqualTo(clock.now.plus(Duration.ofMinutes(5)));
    }

    @Test
    void shortExpiration_refreshesAFifthBefore() {
        ServiceTokenProvider provider = new ServiceTokenProvider(orders, BILLING, List.of(), Duration.ofSeconds(50), clock);
        JwtToken first = provider.token();
        clock.now = clock.now.plusSeconds(39);
        assertThat(provider.token()).isSameAs(first);
        clock.now = clock.now.plusSeconds(1);
        assertThat(provider.token()).isNotSameAs(first);
    }

    @Test
    void invalidArguments() {
        assertThatThrownBy(() -> new ServiceTokenProvider(orders, " ", List.of()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("audience");
        assertThatThrownBy(() -> new ServiceTokenProvider(null, BILLING, List.of()))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("TokenIssuer");
        assertThatThrownBy(() -> new ServiceTokenProvider(orders, BILLING, List.of(), Duration.ZERO, clock))
                .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("positive");
    }
}
