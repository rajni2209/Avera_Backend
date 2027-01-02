package com.avera.auth.internal.repository;

import com.avera.auth.internal.entity.RefreshToken;
import jakarta.persistence.LockModeType;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;
import java.util.UUID;

public interface RefreshTokenRepository
        extends JpaRepository<RefreshToken, UUID> {


    Optional<RefreshToken> findByTokenHash(
            byte[] tokenHash
    );


//    Optional<RefreshToken> findBySessionIdAndStatus(
//            UUID sessionId,
//            RefreshTokenStatus status
//    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT t
            FROM RefreshToken t
            WHERE t.id = :tokenId
            """)
    Optional<RefreshToken> findByIdForUpdate(
            @Param("tokenId") UUID tokenId
    );


//    @Lock(LockModeType.PESSIMISTIC_WRITE)
//    @Query("""
//            SELECT t
//            FROM RefreshToken t
//            WHERE t.sessionId = :sessionId
//            AND t.status = :status
//            """)
//    Optional<RefreshToken> findBySessionAndStatusForUpdate(
//            @Param("sessionId") UUID sessionId,
//            @Param("status") RefreshTokenStatus status
//    );


    @Query("""
        SELECT t
        FROM RefreshToken t
        WHERE t.sessionId = :sessionId
        AND t.status =
            com.avera.auth.internal.entity.RefreshTokenStatus.ACTIVE
        """)
    Optional<RefreshToken> findActiveBySessionId(
            @Param("sessionId") UUID sessionId
    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
        SELECT t
        FROM RefreshToken t
        WHERE t.sessionId = :sessionId
        AND t.status =
            com.avera.auth.internal.entity.RefreshTokenStatus.ACTIVE
        """)
    Optional<RefreshToken> findActiveBySessionIdForUpdate(
            @Param("sessionId") UUID sessionId
    );
}