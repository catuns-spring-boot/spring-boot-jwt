package xyz.catuns.spring.jwt.login.jdbc;

import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import xyz.catuns.spring.jwt.login.RevokedTokenStore;

import javax.sql.DataSource;
import java.time.Instant;

/** Revoked access tokens in the {@code jwt_revoked_token} table of {@code schema.sql}. */
public final class JdbcRevokedTokenStore implements RevokedTokenStore {

    private final JdbcClient jdbc;

    public JdbcRevokedTokenStore(DataSource dataSource) {
        this(JdbcClient.create(dataSource));
    }

    public JdbcRevokedTokenStore(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    @Override
    public void revoke(String jti, Instant expiresAt) {
        try {
            jdbc.sql("INSERT INTO jwt_revoked_token (jti, expires_at) VALUES (?, ?)")
                    .params(jti, JdbcRefreshTokenStore.timestamp(expiresAt))
                    .update();
        } catch (DuplicateKeyException alreadyRevoked) {
            // Revoked twice: nothing more to do
        }
    }

    @Override
    public boolean isRevoked(String jti) {
        return jdbc.sql("SELECT COUNT(*) FROM jwt_revoked_token WHERE jti = ?").param(jti)
                .query(Long.class).single() > 0;
    }

    @Override
    public void deleteExpired(Instant before) {
        jdbc.sql("DELETE FROM jwt_revoked_token WHERE expires_at < ?")
                .param(JdbcRefreshTokenStore.timestamp(before)).update();
    }
}
