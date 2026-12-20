package xyz.catuns.spring.jwt.core.apikey;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HexFormat;
import java.util.regex.Pattern;

/**
 * Makes and hashes API keys. A key is a prefix, an underscore and 32 random bytes in URL-safe
 * Base64, such as {@code ak_Xq3...}: the prefix makes a leaked key easy to recognize. Only its
 * SHA-256 is stored; the key is random enough that a fast hash is safe.
 * <p>
 * From a shell, {@code printf %s "$KEY" | sha256sum} gives the same hash. Run this class to print a
 * new key and its hash: {@code java -cp jwt-core.jar xyz.catuns.spring.jwt.core.apikey.ApiKeys [prefix]}.
 */
public final class ApiKeys {

    /** The default prefix of generated keys. */
    public static final String DEFAULT_PREFIX = "ak";

    private static final Pattern PREFIX = Pattern.compile("[A-Za-z0-9]+(_[A-Za-z0-9]+)*");
    private static final Pattern HASH = Pattern.compile("[0-9a-fA-F]{64}");
    private static final SecureRandom RANDOM = new SecureRandom();

    private ApiKeys() {
    }

    /**
     * A new key and its hash. Show the key once, to whoever will use it, and store the hash.
     *
     * @param value the key
     * @param hash  its SHA-256, as lowercase hex
     */
    public record Generated(String value, String hash) {

        @Override
        public String toString() {
            return "Generated[value=******, hash=" + hash + "]";
        }
    }

    /** A new key with the default prefix. */
    public static Generated generate() {
        return generate(DEFAULT_PREFIX);
    }

    /** A new key with this prefix: letters and digits, words joined by underscores. */
    public static Generated generate(String prefix) {
        if (prefix == null || !PREFIX.matcher(prefix).matches()) {
            throw new IllegalArgumentException("An API key prefix is letters and digits, such as ak or orders_live");
        }
        byte[] random = new byte[32];
        RANDOM.nextBytes(random);
        String value = prefix + "_" + Base64.getUrlEncoder().withoutPadding().encodeToString(random);
        return new Generated(value, hash(value));
    }

    /** The SHA-256 of a key, as lowercase hex. */
    public static String hash(String key) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(key.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException ex) {
            throw new IllegalStateException("SHA-256 is not available", ex);
        }
    }

    /** Whether a value has the form of a hash: 64 hex characters. */
    public static boolean isHash(String value) {
        return value != null && HASH.matcher(value).matches();
    }

    /** Prints a new key and its hash. */
    public static void main(String[] args) {
        Generated key = generate(args.length > 0 ? args[0] : DEFAULT_PREFIX);
        System.out.println("key:  " + key.value());
        System.out.println("hash: " + key.hash());
    }
}
