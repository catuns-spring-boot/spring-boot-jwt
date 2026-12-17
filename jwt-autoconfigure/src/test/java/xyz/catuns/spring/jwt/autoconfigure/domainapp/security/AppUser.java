package xyz.catuns.spring.jwt.autoconfigure.domainapp.security;

import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.ManyToMany;
import jakarta.persistence.Table;
import xyz.catuns.spring.jwt.domain.entity.UserEntity;

import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name = "app_users")
public class AppUser extends UserEntity {

    @ManyToMany(fetch = FetchType.EAGER)
    private Set<AppRole> roles = new HashSet<>();

    @Override
    public Set<AppRole> getRoles() {
        return roles;
    }
}
