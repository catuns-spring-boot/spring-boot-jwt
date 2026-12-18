package xyz.catuns.spring.jwt.core.provider;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtBuilder;
import io.jsonwebtoken.JwtParserBuilder;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import xyz.catuns.spring.jwt.core.exception.JwtSecurityException;
import xyz.catuns.spring.jwt.core.exception.TokenValidationException;
import xyz.catuns.spring.jwt.core.model.JwtToken;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

public class SimpleTokenProvider<T> implements TokenProvider<T> {

    /** HS256, the weakest algorithm {@link Keys#hmacShaKeyFor} picks, needs a key of at least 256 bits. */
    public static final int MIN_SECRET_BITS = 256;

    protected final String secret;
    protected final Duration expiration;
    protected final String issuer;
    /** Adds claims to each token generated. */
    protected TokenGenerator<T> customizer;
    /** Turns the claims of a valid token into {@code T}. */
    protected TokenValidator<T> validator;

    public SimpleTokenProvider(TokenSettings settings) {
        this(settings, TokenGenerator.withDefaults(), TokenValidator.identity());
    }

    public SimpleTokenProvider(TokenSettings settings, TokenGenerator<T> customizer, TokenValidator<T> validator) {
        this(settings.secret(), settings.expiration(), settings.issuer(), customizer, validator);
    }

    public SimpleTokenProvider(String secret, Duration expiration, String issuer) {
        this(secret, expiration, issuer, TokenGenerator.withDefaults(), TokenValidator.identity());
    }
    public SimpleTokenProvider(String secret, Duration expiration, String issuer, TokenGenerator<T> customizer, TokenValidator<T> validator) {
        requireValidSecret(secret);
        this.secret = secret;
        this.expiration = expiration;
        this.issuer = issuer;
        this.customizer = customizer;
        this.validator = validator;
    }

    /**
     * @throws JwtSecurityException if {@code secret} is missing or shorter than {@value #MIN_SECRET_BITS} bits
     */
    public static void requireValidSecret(String secret) {
        if (secret == null || secret.isEmpty()) {
            throw new JwtSecurityException("missing secret");
        }
        int bits = secret.getBytes(StandardCharsets.UTF_8).length * 8;
        if (bits < MIN_SECRET_BITS) {
            throw new JwtSecurityException(
                    "secret must be at least %d bits (%d bytes) for HMAC-SHA signing; it is %d bits"
                            .formatted(MIN_SECRET_BITS, MIN_SECRET_BITS / 8, bits));
        }
    }

    /** Sets what adds claims to each token, before tokens are generated. */
    public void setCustomizer(TokenGenerator<T> customizer) {
        this.customizer = customizer;
    }

    /** Sets what turns the claims of a valid token into {@code T}. */
    public void setValidator(TokenValidator<T> validator) {
        this.validator = validator;
    }


    @Override
    public JwtToken generate(T claims) {
        Instant issuedAt = Instant.now();
        Instant expiration = issuedAt.plus(this.expiration);
        JwtBuilder jwtBuilder = Jwts.builder()
                .issuer(this.issuer)
                .issuedAt(Date.from(issuedAt))
                .expiration(Date.from(expiration))
                .signWith(this.getSecretKey());

        customizer.accept(jwtBuilder, claims);
        String token = jwtBuilder.compact();

        return new JwtToken(token, expiration, issuedAt);
    }

    @Override
    public T validate(String token) throws TokenValidationException {
        try {
            Claims claims = this.getClaims(token);
            return this.validator.apply(claims);
        } catch (Exception e) {
            throw new TokenValidationException(e);
        }
    }

    @Override
    public Claims getClaims(String token) {
        SecretKey secretKey = this.getSecretKey();
        JwtParserBuilder parser = Jwts.parser().verifyWith(secretKey);
        if (this.issuer != null) {
            parser.requireIssuer(this.issuer);
        }
        return parser
                .build()
                .parseSignedClaims(token)
                .getPayload();
    }

    protected SecretKey getSecretKey() {
        return Keys.hmacShaKeyFor(this.secret.getBytes(StandardCharsets.UTF_8));
    }

    public static <T> Builder<T> builder(String secret) {
        return new Builder<>(secret);
    }
    public static <T> Builder<T> builder(TokenSettings settings) {
        return new Builder<>(settings);
    }

    public static final class Builder<T> {

        private final String secret;
        private Duration expiration = TokenSettings.DEFAULT_EXPIRATION;
        private String issuer;
        private TokenGenerator<T> customizer = TokenGenerator.withDefaults();
        private TokenValidator<T> validator = TokenValidator.identity();

        private Builder(String secret) {
            if (secret == null || secret.isEmpty()) {
                throw new JwtSecurityException("missing secret");
            }
            this.secret = secret;
        }

        private Builder(TokenSettings settings) {
            this(settings.secret());
            this.settings(settings);
        }

        /** Takes the expiration and issuer of {@code settings}; the secret is the builder's. */
        public Builder<T> settings(TokenSettings settings) {
            this.expiration = settings.expiration();
            this.issuer = settings.issuer();
            return this;
        }

        public Builder<T> expiration(Duration expiration) {
            this.expiration = expiration;
            return this;
        }

        public Builder<T> issuer(String issuer) {
            this.issuer = issuer;
            return this;
        }

        public Builder<T> customizer(TokenGenerator<T> customizer) {
            this.customizer = customizer;
            return this;
        }

        public Builder<T> validator(TokenValidator<T> validator) {
            this.validator = validator;
            return this;
        }

        public SimpleTokenProvider<T> build() {
            return new SimpleTokenProvider<>(secret, expiration, issuer, customizer, validator);
        }
    }

}
