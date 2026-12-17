package xyz.catuns.spring.jwt.autoconfigure.domainapp;

import org.springframework.boot.autoconfigure.AutoConfigurationPackage;
import org.springframework.context.annotation.Configuration;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtDomain;
import xyz.catuns.spring.jwt.autoconfigure.annotation.EnableJwtSecurity;
import xyz.catuns.spring.jwt.autoconfigure.domainapp.security.AppRole;
import xyz.catuns.spring.jwt.autoconfigure.domainapp.security.AppUser;
import xyz.catuns.spring.jwt.autoconfigure.domainapp.security.AppUserRepository;

/** An application whose security entities live in a sub-package, next to its other entities. */
@Configuration(proxyBeanMethods = false)
@AutoConfigurationPackage
@EnableJwtSecurity
@EnableJwtDomain(
        userEntityClass = AppUser.class,
        roleEntityClass = AppRole.class,
        userRepositoryClass = AppUserRepository.class)
public class DomainApp {
}
