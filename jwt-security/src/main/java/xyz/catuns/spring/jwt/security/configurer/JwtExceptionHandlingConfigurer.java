package xyz.catuns.spring.jwt.security.configurer;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import xyz.catuns.spring.jwt.security.exception.handler.ErrorResponseSettings;
import xyz.catuns.spring.jwt.security.exception.handler.JwtAccessDeniedHandler;
import xyz.catuns.spring.jwt.security.exception.handler.JwtAuthenticationEntryPoint;

public class JwtExceptionHandlingConfigurer {
    private AuthenticationEntryPoint authenticationEntryPoint;
    private AccessDeniedHandler accessDeniedHandler;
    private ObjectMapper objectMapper;
    private ErrorResponseSettings settings = ErrorResponseSettings.DEFAULTS;

    /**
     * Configure custom authentication entry point
     */
    public JwtExceptionHandlingConfigurer authenticationEntryPoint(AuthenticationEntryPoint entryPoint) {
        this.authenticationEntryPoint = entryPoint;
        return this;
    }

    /**
     * Configure custom access denied handler
     */
    public JwtExceptionHandlingConfigurer accessDeniedHandler(AccessDeniedHandler handler) {
        this.accessDeniedHandler = handler;
        return this;
    }

    /**
     * Configure ObjectMapper for JSON error responses
     */
    public JwtExceptionHandlingConfigurer objectMapper(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
        return this;
    }

    /**
     * What the default 401 and 403 responses include
     */
    public JwtExceptionHandlingConfigurer settings(ErrorResponseSettings settings) {
        this.settings = settings;
        return this;
    }

    /**
     * Initialize default handlers if not explicitly set
     */
    void initializeDefaults(HttpSecurity http) {
        if (objectMapper == null) {
            objectMapper = http.getSharedObject(ObjectMapper.class);
            if (objectMapper == null) {
                objectMapper = JsonMapper.builder().build();
            }
        }

        if (authenticationEntryPoint == null) {
            authenticationEntryPoint = new JwtAuthenticationEntryPoint(objectMapper, settings);
        }

        if (accessDeniedHandler == null) {
            accessDeniedHandler = new JwtAccessDeniedHandler(objectMapper, settings);
        }
    }

    AuthenticationEntryPoint getAuthenticationEntryPoint() {
        return authenticationEntryPoint;
    }

    AccessDeniedHandler getAccessDeniedHandler() {
        return accessDeniedHandler;
    }
}
