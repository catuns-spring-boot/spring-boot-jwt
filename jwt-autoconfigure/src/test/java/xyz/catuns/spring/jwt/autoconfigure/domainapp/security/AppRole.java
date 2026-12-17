package xyz.catuns.spring.jwt.autoconfigure.domainapp.security;

import jakarta.persistence.Entity;
import jakarta.persistence.Table;
import xyz.catuns.spring.jwt.domain.entity.RoleEntity;

@Entity
@Table(name = "app_roles")
public class AppRole extends RoleEntity {
}
