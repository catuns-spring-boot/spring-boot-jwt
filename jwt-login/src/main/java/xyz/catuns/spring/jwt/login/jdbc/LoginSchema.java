package xyz.catuns.spring.jwt.login.jdbc;

import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.jdbc.datasource.init.ResourceDatabasePopulator;

import javax.sql.DataSource;

/** The tables of the JDBC stores, from {@code classpath:xyz/catuns/spring/jwt/login/schema.sql}. */
public final class LoginSchema {

    /** The schema's location, for migrations or {@code spring.sql.init}. */
    public static final String LOCATION = "classpath:xyz/catuns/spring/jwt/login/schema.sql";

    private LoginSchema() {
    }

    /**
     * Fails if the tables do not exist, naming how to create them.
     *
     * @throws IllegalStateException if a table is missing
     */
    public static void verify(DataSource dataSource) {
        JdbcClient jdbc = JdbcClient.create(dataSource);
        for (String table : new String[]{"jwt_refresh_token", "jwt_revoked_token"}) {
            try {
                jdbc.sql("SELECT COUNT(*) FROM " + table + " WHERE 1 = 0").query(Long.class).single();
            } catch (DataAccessException ex) {
                throw new IllegalStateException("jwt-login's table " + table + " is missing: apply " + LOCATION
                        + " with your migrations, or set jwt.login.jdbc.initialize-schema=true", ex);
            }
        }
    }

    /** Creates the tables that do not exist yet. */
    public static void create(DataSource dataSource) {
        new ResourceDatabasePopulator(new ClassPathResource("xyz/catuns/spring/jwt/login/schema.sql"))
                .execute(dataSource);
    }
}
