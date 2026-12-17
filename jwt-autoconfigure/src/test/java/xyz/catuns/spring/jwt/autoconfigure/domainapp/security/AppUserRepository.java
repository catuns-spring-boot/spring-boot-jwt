package xyz.catuns.spring.jwt.autoconfigure.domainapp.security;

import xyz.catuns.spring.jwt.domain.repository.UserEntityRepository;

public interface AppUserRepository extends UserEntityRepository<AppUser> {
}
