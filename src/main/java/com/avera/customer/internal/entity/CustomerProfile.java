package com.avera.customer.internal.entity;

import com.avera.auth.api.IdentityType;
import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

import java.time.Instant;
import java.time.LocalDate;
import java.util.UUID;

@Entity
@Table(name = "customer_profiles")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class CustomerProfile {

    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;

    @Column(
            name = "identity_id",
            nullable = false,
            unique = true,
            updatable = false
    )
    private UUID identityId;

    @Enumerated(EnumType.STRING)
    @Column(
            name = "identity_type",
            nullable = false,
            length = 16,
            updatable = false
    )
    private IdentityType identityType;

    @Column(name = "display_name", length = 150)
    private String displayName;

    @Column(name = "contact_email", length = 254)
    private String contactEmail;

    @Column(name = "date_of_birth")
    private LocalDate dateOfBirth;

    @Column(
            name = "created_at",
            nullable = false,
            updatable = false
    )
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;


    public static CustomerProfile create(
            UUID identityId,
            Instant now
    ) {
        CustomerProfile profile = new CustomerProfile();

        profile.identityId = identityId;
        profile.identityType = IdentityType.CUSTOMER;
        profile.createdAt = now;
        profile.updatedAt = now;

        return profile;
    }


    public void updateProfile(
            String displayName,
            String contactEmail,
            LocalDate dateOfBirth,
            Instant now
    ) {
        this.displayName = displayName;
        this.contactEmail = contactEmail;
        this.dateOfBirth = dateOfBirth;
        this.updatedAt = now;
    }

}
