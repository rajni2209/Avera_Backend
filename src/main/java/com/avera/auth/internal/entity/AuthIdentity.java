package com.avera.auth.internal.entity;

import com.avera.auth.api.IdentityStatus;
import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.*;

import java.time.Instant;
import java.util.UUID;

@Entity
@Table(name = "auth_identities")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class AuthIdentity {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Enumerated(EnumType.STRING)
    @Column(
            name = "identity_type",
            nullable = false,
            length = 16,
            updatable = false
    )
    private IdentityType identityType;

    @Column(name = "mobile_number", length = 16)
    private String mobileNumber;

    @Column(name = "email", length = 254)
    private String email;

    @Column(name = "mobile_verified_at")
    private Instant mobileVerifiedAt;

    @Column(name = "email_verified_at")
    private Instant emailVerifiedAt;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 24)
    private IdentityStatus status;

    @Column(
            name = "created_at",
            nullable = false,
            updatable = false
    )
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;


    public static AuthIdentity createVerifiedCustomer(
            String mobileNumber,
            Instant now
    ) {
        AuthIdentity identity = new AuthIdentity();

        identity.identityType = IdentityType.CUSTOMER;
        identity.mobileNumber = mobileNumber;
        identity.mobileVerifiedAt = now;
        identity.status = IdentityStatus.ACTIVE;
        identity.createdAt = now;
        identity.updatedAt = now;

        return identity;
    }

    public static AuthIdentity createStaff(
            String mobileNumber,
            String email,
            Instant now
    ) {
        AuthIdentity identity = new AuthIdentity();

        identity.identityType = IdentityType.STAFF;
        identity.mobileNumber = mobileNumber;
        identity.email = email;
        identity.status = IdentityStatus.PENDING_ACTIVATION;
        identity.createdAt = now;
        identity.updatedAt = now;

        return identity;
    }

    public boolean isActive() {
        return status == IdentityStatus.ACTIVE;
    }

    public boolean isCustomer() {
        return identityType == IdentityType.CUSTOMER;
    }

    public boolean isStaff() {
        return identityType == IdentityType.STAFF;
    }

    public boolean isPendingActivation() {
        return status == IdentityStatus.PENDING_ACTIVATION;
    }

    public void activateAfterPasswordChange(Instant now) {

        if (!isStaff() || !isPendingActivation()) {

            throw new IllegalStateException(
                    "Only pending staff accounts can be activated."
            );
        }

        this.status = IdentityStatus.ACTIVE;

        this.updatedAt = java.util.Objects.requireNonNull(now);
    }

}
