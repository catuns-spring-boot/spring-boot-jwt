package xyz.catuns.spring.jwt.login;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabase;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseBuilder;
import org.springframework.jdbc.datasource.embedded.EmbeddedDatabaseType;
import xyz.catuns.spring.jwt.core.apikey.ApiKeys;
import xyz.catuns.spring.jwt.login.jdbc.JdbcRefreshTokenStore;
import xyz.catuns.spring.jwt.login.jdbc.JdbcRevokedTokenStore;
import xyz.catuns.spring.jwt.login.jdbc.LoginSchema;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RefreshTokensTest {

    static EmbeddedDatabase database;

    @BeforeAll
    static void createDatabase() {
        database = new EmbeddedDatabaseBuilder().setType(EmbeddedDatabaseType.H2).generateUniqueName(true).build();
        LoginSchema.create(database);
        LoginSchema.create(database); // twice: IF NOT EXISTS
    }

    @AfterAll
    static void dropDatabase() {
        database.shutdown();
    }

    static Stream<Arguments> stores() {
        return Stream.of(Arguments.of("memory", new InMemoryRefreshTokenStore()),
                Arguments.of("jdbc", new JdbcRefreshTokenStore(database)));
    }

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

    @ParameterizedTest(name = "{0}")
    @MethodSource("stores")
    void rotate_issuesTheNextTokenOfTheFamily(String name, RefreshTokenStore store) {
        RefreshTokens tokens = new RefreshTokens(store, Duration.ofDays(14), Clock.systemUTC());
        RefreshTokens.Issued first = tokens.issue("alice");
        RefreshTokens.Issued second = tokens.rotate(first.value());
        assertThat(second.stored().familyId()).isEqualTo(first.stored().familyId());
        assertThat(second.stored().username()).isEqualTo("alice");
        assertThat(second.value()).isNotEqualTo(first.value());
        assertThat(store.findByHash(ApiKeys.hash(first.value()))).get().extracting(RefreshToken::usedAt).isNotNull();
        assertThat(first.toString()).doesNotContain(first.value());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("stores")
    void reuse_revokesTheWholeFamily(String name, RefreshTokenStore store) {
        RefreshTokens tokens = new RefreshTokens(store, Duration.ofDays(14), Clock.systemUTC());
        RefreshTokens.Issued first = tokens.issue("alice");
        RefreshTokens.Issued second = tokens.rotate(first.value());
        RefreshTokens.Issued other = tokens.issue("alice");

        assertThatThrownBy(() -> tokens.rotate(first.value()))
                .isInstanceOfSatisfying(InvalidRefreshTokenException.class, ex -> assertThat(ex.isReused()).isTrue());
        assertThatThrownBy(() -> tokens.rotate(second.value()))
                .isInstanceOfSatisfying(InvalidRefreshTokenException.class, ex -> assertThat(ex.isReused()).isFalse());
        assertThat(tokens.rotate(other.value()).stored().familyId()).as("another login").isEqualTo(other.stored().familyId());
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("stores")
    void expiredAndUnknownTokens(String name, RefreshTokenStore store) {
        MutableClock clock = new MutableClock();
        RefreshTokens tokens = new RefreshTokens(store, Duration.ofDays(1), clock);
        RefreshTokens.Issued issued = tokens.issue("alice");
        clock.now = clock.now.plus(Duration.ofDays(1));
        assertThatThrownBy(() -> tokens.rotate(issued.value())).isInstanceOf(InvalidRefreshTokenException.class);
        assertThatThrownBy(() -> tokens.rotate("unknown")).isInstanceOf(InvalidRefreshTokenException.class);
        assertThatThrownBy(() -> tokens.rotate(" ")).isInstanceOf(InvalidRefreshTokenException.class);

        store.deleteExpired(clock.now.plusSeconds(1));
        assertThat(store.findByHash(issued.stored().hash())).isEmpty();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("stores")
    void concurrentRefreshes_onlyOneWins(String name, RefreshTokenStore store) throws Exception {
        RefreshTokens tokens = new RefreshTokens(store, Duration.ofDays(14), Clock.systemUTC());
        RefreshTokens.Issued issued = tokens.issue("alice");
        List<Callable<Boolean>> refreshes = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            refreshes.add(() -> {
                try {
                    tokens.use(issued.value());
                    return true;
                } catch (InvalidRefreshTokenException ex) {
                    return false;
                }
            });
        }
        try (ExecutorService executor = Executors.newFixedThreadPool(8)) {
            long wins = 0;
            for (Future<Boolean> result : executor.invokeAll(refreshes)) {
                wins += result.get() ? 1 : 0;
            }
            assertThat(wins).isEqualTo(1);
        }
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("stores")
    void revoke_logsOutTheFamily(String name, RefreshTokenStore store) {
        RefreshTokens tokens = new RefreshTokens(store, Duration.ofDays(14), Clock.systemUTC());
        RefreshTokens.Issued issued = tokens.issue("alice");
        tokens.revoke(issued.value());
        tokens.revoke("unknown");
        assertThatThrownBy(() -> tokens.rotate(issued.value())).isInstanceOf(InvalidRefreshTokenException.class);
    }

    static Stream<Arguments> revocations() {
        return Stream.of(Arguments.of("memory", new InMemoryRevokedTokenStore()),
                Arguments.of("jdbc", new JdbcRevokedTokenStore(database)));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("revocations")
    void revokedTokens(String name, RevokedTokenStore store) {
        Instant expiry = Instant.parse("2026-12-20T11:00:00Z");
        String jti = "jti-" + name;
        assertThat(store.isRevoked(jti)).isFalse();
        store.revoke(jti, expiry);
        store.revoke(jti, expiry);
        assertThat(store.isRevoked(jti)).isTrue();
        store.deleteExpired(expiry.plusSeconds(1));
        assertThat(store.isRevoked(jti)).isFalse();
    }
}
