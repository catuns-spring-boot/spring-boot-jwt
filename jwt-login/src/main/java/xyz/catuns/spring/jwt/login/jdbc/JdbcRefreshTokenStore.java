package xyz.catuns.spring.jwt.login.jdbc;

import org.springframework.jdbc.core.simple.JdbcClient;
import xyz.catuns.spring.jwt.login.RefreshToken;
import xyz.catuns.spring.jwt.login.RefreshTokenStore;

import javax.sql.DataSource;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.Optional;

/** Refresh tokens in the {@code jwt_refresh_token} table of {@code schema.sql}. */
public final class JdbcRefreshTokenStore implements RefreshTokenStore {

    private final JdbcClient jdbc;

    public JdbcRefreshTokenStore(DataSource dataSource) {
        this(JdbcClient.create(dataSource));
    }

    public JdbcRefreshTokenStore(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void save(RefreshToken token) {
        jdbc.sql("INSERT INTO jwt_refresh_token (token_hash, family_id, username, issued_at, expires_at, used_at, revoked) "
                        + "VALUES (?, ?, ?, ?, ?, ?, ?)")
                .params(token.hash(), token.familyId(), token.username(), timestamp(token.issuedAt()),
                        timestamp(token.expiresAt()), timestamp(token.usedAt()), token.revoked())
                .update();
    }

    @Override
    public Optional<RefreshToken> findByHash(String hash) {
        return jdbc.sql("SELECT token_hash, family_id, username, issued_at, expires_at, used_at, revoked "
                        + "FROM jwt_refresh_token WHERE token_hash = ?")
                .param(hash)
                .query((rs, row) -> new RefreshToken(rs.getString(1), rs.getString(2), rs.getString(3),
                        instant(rs.getTimestamp(4)), instant(rs.getTimestamp(5)), instant(rs.getTimestamp(6)),
                        rs.getBoolean(7)))
                .optional();
    }

    @Override
    public boolean markUsed(String hash, Instant usedAt) {
        return jdbc.sql("UPDATE jwt_refresh_token SET used_at = ? "
                        + "WHERE token_hash = ? AND used_at IS NULL AND revoked = FALSE")
                .params(timestamp(usedAt), hash)
                .update() == 1;
    }

    @Override
    public void revokeFamily(String familyId) {
        jdbc.sql("UPDATE jwt_refresh_token SET revoked = TRUE WHERE family_id = ?").param(familyId).update();
    }

    @Override
    public void deleteExpired(Instant before) {
        jdbc.sql("DELETE FROM jwt_refresh_token WHERE expires_at < ?").param(timestamp(before)).update();
    }

    static Timestamp timestamp(Instant instant) {
        return instant == null ? null : Timestamp.from(instant);
    }

    static Instant instant(Timestamp timestamp) {
        return timestamp == null ? null : timestamp.toInstant();
    }
}
