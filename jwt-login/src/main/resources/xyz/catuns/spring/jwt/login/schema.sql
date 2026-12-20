-- Tables of JdbcRefreshTokenStore and JdbcRevokedTokenStore. Apply it with your migrations
-- (Flyway, Liquibase), or set jwt.login.jdbc.initialize-schema=true.
CREATE TABLE IF NOT EXISTS jwt_refresh_token (
    token_hash  VARCHAR(64)  NOT NULL PRIMARY KEY,
    family_id   VARCHAR(36)  NOT NULL,
    username    VARCHAR(255) NOT NULL,
    issued_at   TIMESTAMP    NOT NULL,
    expires_at  TIMESTAMP    NOT NULL,
    used_at     TIMESTAMP,
    revoked     BOOLEAN      NOT NULL
);
CREATE INDEX IF NOT EXISTS jwt_refresh_token_family ON jwt_refresh_token (family_id);

CREATE TABLE IF NOT EXISTS jwt_revoked_token (
    jti         VARCHAR(255) NOT NULL PRIMARY KEY,
    expires_at  TIMESTAMP    NOT NULL
);
