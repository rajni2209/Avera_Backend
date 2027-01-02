package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_password_credentials")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class PasswordCredential {

    @Id
    @Column(name = "identity_id")
    private UUID identityId;

    @Enumerated(EnumType.STRING)
    @Column(
            name = "identity_type",
            nullable = false,
            length = 16,
            updatable = false
    )
    private IdentityType identityType;

    @Column(
            name = "password_hash",
            nullable = false,
            columnDefinition = "TEXT"
    )
    private String passwordHash;

    @Column(
            name = "must_change_password",
            nullable = false
    )
    private boolean mustChangePassword;

    @Column(
            name = "password_changed_at",
            nullable = false
    )
    private Instant passwordChangedAt;

    @Column(
            name = "created_at",
            nullable = false,
            updatable = false
    )
    private Instant createdAt;

    @Column(
            name = "credential_version",
            nullable = false
    )
    private long credentialVersion;


    public static PasswordCredential createTemporaryCredential(
            UUID identityId,
            String encodedPassword,
            Instant now
    ) {
        PasswordCredential credential =
                new PasswordCredential();

        credential.identityId = identityId;
        credential.identityType = IdentityType.STAFF;
        credential.passwordHash = encodedPassword;
        credential.mustChangePassword = true;
        credential.passwordChangedAt = now;
        credential.createdAt = now;
        credential.credentialVersion = 1L;

        return credential;
    }


    public void changePassword(
            String encodedPassword,
            Instant now
    ) {

        long nextVersion = Math.incrementExact(credentialVersion);

        this.passwordHash = encodedPassword;
        this.passwordChangedAt = now;
        this.mustChangePassword = false;
        this.credentialVersion = nextVersion;
    }


    public void resetTemporaryPassword(
            String encodedPassword,
            Instant now
    ) {

        long nextVersion = Math.incrementExact(credentialVersion);

        this.passwordHash = encodedPassword;
        this.passwordChangedAt = now;
        this.mustChangePassword = true;
        this.credentialVersion = nextVersion;
    }
}