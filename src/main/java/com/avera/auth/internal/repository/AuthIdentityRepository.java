package com.avera.auth.internal.repository;

import com.avera.auth.api.IdentityType;
import com.avera.auth.internal.entity.AuthIdentity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

public interface AuthIdentityRepository extends JpaRepository<AuthIdentity, UUID> {

    Optional<AuthIdentity> findByIdentityTypeAndMobileNumber(
            IdentityType identityType,
            String mobileNumber
    );

    Optional<AuthIdentity> findByIdentityTypeAndEmail(
            IdentityType identityType,
            String email
    );

    boolean existsByIdentityTypeAndMobileNumber(
            IdentityType identityType,
            String mobileNumber
    );

    boolean existsByIdentityTypeAndEmail(
            IdentityType identityType,
            String email
    );

}
