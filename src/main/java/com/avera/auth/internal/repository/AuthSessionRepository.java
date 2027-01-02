package com.avera.auth.internal.repository;

import com.avera.auth.internal.entity.AuthSession;
import com.avera.auth.internal.entity.SessionStatus;
import jakarta.persistence.LockModeType;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface AuthSessionRepository
        extends JpaRepository<AuthSession, UUID> {


    Optional<AuthSession> findByIdAndIdentityId(
            UUID id,
            UUID identityId
    );


    List<AuthSession> findByIdentityIdAndStatusOrderBySessionSlotAsc(
            UUID identityId,
            SessionStatus status
    );


    long countByIdentityIdAndStatus(
            UUID identityId,
            SessionStatus status
    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT s
            FROM AuthSession s
            WHERE s.id = :sessionId
            """)
    Optional<AuthSession> findByIdForUpdate(
            @Param("sessionId") UUID sessionId
    );


    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("""
            SELECT s
            FROM AuthSession s
            WHERE s.identityId = :identityId
            AND s.status = :status
            ORDER BY s.sessionSlot ASC
            """)
    List<AuthSession> findByIdentityAndStatusForUpdate(
            @Param("identityId") UUID identityId,
            @Param("status") SessionStatus status
    );


    @Query("""
            SELECT s
            FROM AuthSession s
            WHERE s.identityId = :identityId
            AND s.status = :status
            AND s.createdAt <= :now
            AND s.idleExpiresAt > :now
            AND s.absoluteExpiresAt > :now
            ORDER BY s.sessionSlot ASC
            """)
    List<AuthSession> findUsableSessions(
            @Param("identityId") UUID identityId,
            @Param("status") SessionStatus status,
            @Param("now") Instant now
    );
}