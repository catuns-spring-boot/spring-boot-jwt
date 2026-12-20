package xyz.catuns.spring.jwt.login;

import java.time.Instant;

/**
 * A stored refresh token: its hash, never the token. Each login starts a family; each refresh
 * uses one token and adds the next to its family.
 *
 * @param hash      the SHA-256 of the token, as lowercase hex
 * @param familyId  the login this token descends from
 * @param username  whose token it is
 * @param issuedAt  when it was issued
 * @param expiresAt when it stops working
 * @param usedAt    when it was used for a refresh; {@code null} if not yet
 * @param revoked   whether its family has been revoked
 */
public record RefreshToken(String hash, String familyId, String username, Instant issuedAt, Instant expiresAt,
                           Instant usedAt, boolean revoked) {

    /** Whether it can still be used at this time. */
    public boolean isUsable(Instant now) {
        return !revoked && usedAt == null && now.isBefore(expiresAt);
    }
}
