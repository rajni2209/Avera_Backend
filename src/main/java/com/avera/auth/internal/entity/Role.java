package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_roles")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Role {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false, length = 64,
            updatable = false)
    private String code;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Enumerated(EnumType.STRING)
    @Column(name = "identity_type",
            nullable = false,
            length = 16,
            updatable = false)
    private IdentityType identityType;

    @Enumerated(EnumType.STRING)
    @Column(name = "role_scope",
            nullable = false,
            length = 16,
            updatable = false)
    private RoleScope roleScope;

    @Column(name = "is_active", nullable = false)
    private boolean active;

    @Column(name = "created_at",
            nullable = false,
            updatable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;


    public void deactivate(Instant now) {
        this.active = false;
        this.updatedAt = now;
    }


    public void activate(Instant now) {
        this.active = true;
        this.updatedAt = now;
    }
}