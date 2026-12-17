package xyz.catuns.spring.jwt.autoconfigure.domainapp;

import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.context.annotation.Configuration;

/** The same application without {@code @EnableJwtDomain}. */
@Configuration(proxyBeanMethods = false)
@AutoConfigurationPackage
public class PlainApp {
}
