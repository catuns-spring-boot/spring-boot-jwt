package xyz.catuns.spring.jwt.autoconfigure.domainapp.orders;

import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.Id;

@Entity
public class PurchaseOrder {
    @Id
    @GeneratedValue
    Long id;
}
