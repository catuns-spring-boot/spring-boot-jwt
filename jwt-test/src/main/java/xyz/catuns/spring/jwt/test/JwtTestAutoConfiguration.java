package xyz.catuns.spring.jwt.test;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import xyz.catuns.spring.jwt.core.token.TokenIssuer;

/**
 * {@link TestTokens} in tests of applications that issue tokens. Only on the test classpath, where
 * {@code jwt-test} is.
 */
@AutoConfiguration(afterName = "xyz.catuns.spring.jwt.autoconfigure.JwtAutoConfiguration")
public class JwtTestAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnBean(TokenIssuer.class)
    public TestTokens testTokens(TokenIssuer issuer) {
        return new TestTokens(issuer);
    }
}
