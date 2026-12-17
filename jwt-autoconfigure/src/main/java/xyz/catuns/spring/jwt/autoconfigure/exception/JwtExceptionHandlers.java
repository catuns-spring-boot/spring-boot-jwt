package xyz.catuns.spring.jwt.autoconfigure.exception;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.core.annotation.Order;
import org.springframework.http.ProblemDetail;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import xyz.catuns.spring.jwt.security.exception.handler.JwtSecurityControllerAdvice;

@AutoConfiguration
@ConditionalOnClass({RestControllerAdvice.class, ProblemDetail.class})
@ConditionalOnProperty(prefix = "jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@ConditionalOnWebApplication(
        type = ConditionalOnWebApplication.Type.SERVLET
)
public class JwtExceptionHandlers {

    private static final Logger log = LoggerFactory.getLogger(JwtExceptionHandlers.class);

    @Bean
    @Order(10)
    public JwtSecurityControllerAdvice defaultJwtSecurityControllerAdvice() {
        log.debug("Registering JwtSecurityControllerAdvice");
        return new JwtSecurityControllerAdvice();
    }
}
