package com.avera.auth.internal.repository;

import com.avera.auth.api.IdentityType;
import com.avera.auth.internal.entity.AuthIdentity;
import org.springframework.data.jpa.repository.JpaRepository;

import java.util.Optional;
import java.util.UUID;

import jakarta.persistence.LockModeType;

import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;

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

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT i
        FROM AuthIdentity i
        WHERE i.identityType = :identityType
        AND i.mobileNumber = :mobileNumber
        """)
    Optional<AuthIdentity> findByMobileForUpdate(

            @Param("identityType")
            IdentityType identityType,

            @Param("mobileNumber")
            String mobileNumber
    );


    @Modifying(flushAutomatically = true)
    @Query(value = """
        INSERT INTO auth_identities (

            id,
            identity_type,
            mobile_number,
            mobile_verified_at,
            status,
            created_at,
            updated_at

        ) VALUES (

            :identityId,
            'CUSTOMER',
            :mobileNumber,
            :now,
            'ACTIVE',
            :now,
            :now
        )

        ON CONFLICT (
            identity_type,
            mobile_number
        )

        DO NOTHING

        """, nativeQuery = true)
    int insertVerifiedCustomerIfAbsent(

            @Param("identityId")
            UUID identityId,

            @Param("mobileNumber")
            String mobileNumber,

            @Param("now")
            Instant now
    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT i
        FROM AuthIdentity i
        WHERE i.id = :identityId
        """)
    Optional<AuthIdentity> findByIdForUpdate(
            @Param("identityId") UUID identityId
    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT i
        FROM AuthIdentity i
        WHERE i.identityType = :identityType
        AND i.email = :email
        """)
    Optional<AuthIdentity> findByEmailForUpdate(

            @Param("identityType")
            IdentityType identityType,

            @Param("email")
            String email
    );
}
