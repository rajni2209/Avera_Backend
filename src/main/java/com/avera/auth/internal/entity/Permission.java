package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_permissions")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class Permission {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(nullable = false,
            length = 100,
            updatable = false)
    private String code;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "module_code",
            nullable = false,
            length = 32,
            updatable = false)
    private String moduleCode;

    @Enumerated(EnumType.STRING)
    @Column(name = "identity_type",
            nullable = false,
            length = 16,
            updatable = false)
    private IdentityType identityType;

    @Column(name = "created_at",
            nullable = false,
            updatable = false)
    private Instant createdAt;
}