package com.avera.auth.internal.service;

import com.avera.auth.api.IdentityStatus;
import com.avera.auth.api.IdentityType;

import com.avera.auth.internal.dto.StaffAuthenticationResult;
import com.avera.auth.internal.dto.StaffAuthenticationStatus;
import com.avera.auth.internal.dto.StaffLoginRequest;

import com.avera.auth.internal.entity.AuthIdentity;
import com.avera.auth.internal.entity.PasswordCredential;

import com.avera.auth.internal.password.StaffPasswordService;
import com.avera.auth.internal.password.TemporaryPasswordGenerator;

import com.avera.auth.internal.repository.AuthIdentityRepository;
import com.avera.auth.internal.repository.PasswordCredentialRepository;

import com.avera.auth.internal.validation.MobileNumberNormalizer;
import com.avera.auth.internal.validation.StaffEmailNormalizer;

import com.avera.common.api.AveraException;

import com.avera.auth.internal.ratelimit.StaffLoginRateLimiter;

import java.net.InetAddress;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class StaffAuthenticationServiceTest {

    private static final String EMAIL =
            "manager@example.test";

    private static final String MOBILE =
            "+12025550190";

    private static final String PASSWORD =
            "River@82";

    private static final String STORED_HASH =
            "TEST_STORED_HASH";

    private static final long CREDENTIAL_VERSION = 2L;

    private static final String DUMMY_HASH =
            "TEST_DUMMY_HASH";

    private static final Instant NOW =
            Instant.parse("2026-12-31T10:00:00Z");


    private AuthIdentityRepository identityRepository;

    private PasswordCredentialRepository credentialRepository;

    private StaffPasswordService passwordService;

    private StaffAuthenticationService authenticationService;

    private UUID identityId;

    private static final InetAddress CLIENT_ADDRESS =
            InetAddress.getLoopbackAddress();

    private StaffLoginRateLimiter rateLimiter;



    @BeforeEach
    void setUp() {

        rateLimiter = mock(StaffLoginRateLimiter.class);

        identityId = UUID.randomUUID();

        identityRepository =
                mock(AuthIdentityRepository.class);

        credentialRepository =
                mock(PasswordCredentialRepository.class);

        passwordService =
                mock(StaffPasswordService.class);


        TemporaryPasswordGenerator generator =
                mock(TemporaryPasswordGenerator.class);


        when(generator.generate())
                .thenReturn("DummyTestPass82");


        when(passwordService.encodeNewPassword(
                "DummyTestPass82"
        )).thenReturn(DUMMY_HASH);


        authenticationService =
                new StaffAuthenticationService(

                        identityRepository,

                        credentialRepository,

                        passwordService,

                        new MobileNumberNormalizer(),

                        new StaffEmailNormalizer(),

                        generator,

                        rateLimiter,

                        Clock.fixed(
                                NOW,
                                ZoneOffset.UTC
                        )
                );
    }


    @Test
    void authenticatesActiveStaffUsingEmail() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );

        StaffAuthenticationResult result =
                authenticationService.authenticate(CLIENT_ADDRESS,

                        new StaffLoginRequest(
                                EMAIL,
                                PASSWORD
                        )
                );


        assertEquals(
                identityId,
                result.identityId()
        );

        assertEquals(

                StaffAuthenticationStatus.PASSWORD_VERIFIED,

                result.status()
        );

        assertFalse(
                result.requiresPasswordChange()
        );

        assertEquals(
                NOW,
                result.authenticatedAt()
        );
        assertEquals(

                CREDENTIAL_VERSION,

                result.credentialVersion()
        );
    }


    @Test
    void authenticatesUsingNormalizedEmail() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );

        StaffAuthenticationResult result =
                authenticationService.authenticate(CLIENT_ADDRESS,

                        new StaffLoginRequest(

                                " Manager@Example.TEST ",

                                PASSWORD
                        )
                );


        assertEquals(
                identityId,
                result.identityId()
        );


        verify(identityRepository)
                .findByIdentityTypeAndEmail(

                        IdentityType.STAFF,

                        EMAIL
                );
    }


    @Test
    void authenticatesUsingNormalizedMobile() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );

        StaffAuthenticationResult result =
                authenticationService.authenticate(CLIENT_ADDRESS,

                        new StaffLoginRequest(

                                "+1 202-555-0190",

                                PASSWORD
                        )
                );


        assertEquals(
                identityId,
                result.identityId()
        );


        verify(identityRepository)
                .findByIdentityTypeAndMobileNumber(

                        IdentityType.STAFF,

                        MOBILE
                );
    }


    @Test
    void requiresPasswordChangeForNewStaff() {

        givenStaff(
                IdentityStatus.PENDING_ACTIVATION,
                true
        );

        StaffAuthenticationResult result =
                authenticationService.authenticate(CLIENT_ADDRESS,

                        new StaffLoginRequest(
                                EMAIL,
                                PASSWORD
                        )
                );


        assertEquals(

                StaffAuthenticationStatus
                        .PASSWORD_CHANGE_REQUIRED,

                result.status()
        );

        assertTrue(
                result.requiresPasswordChange()
        );
        assertEquals(

                1L,

                result.credentialVersion()
        );
    }


    @Test
    void requiresPasswordChangeAfterPasswordReset() {

        givenStaff(
                IdentityStatus.ACTIVE,
                true
        );

        StaffAuthenticationResult result =
                authenticationService.authenticate(CLIENT_ADDRESS,

                        new StaffLoginRequest(
                                EMAIL,
                                PASSWORD
                        )
                );


        assertTrue(
                result.requiresPasswordChange()
        );
        assertEquals(

                CREDENTIAL_VERSION,

                result.credentialVersion()
        );
    }


    @Test
    void rejectsIncorrectPassword() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );

        when(passwordService.matches(

                "WrongPass82",

                STORED_HASH

        )).thenReturn(false);


        assertInvalidCredentials(

                new StaffLoginRequest(

                        EMAIL,

                        "WrongPass82"
                )
        );
    }


    @Test
    void rejectsDisabledStaffEvenWithCorrectPassword() {

        givenStaff(
                IdentityStatus.DISABLED,
                false
        );


        assertInvalidCredentials(

                new StaffLoginRequest(
                        EMAIL,
                        PASSWORD
                )
        );


        verify(passwordService).matches(

                PASSWORD,

                STORED_HASH
        );
    }


    @Test
    void rejectsPendingStaffWithoutPasswordChangeFlag() {

        givenStaff(
                IdentityStatus.PENDING_ACTIVATION,
                false
        );


        assertInvalidCredentials(

                new StaffLoginRequest(
                        EMAIL,
                        PASSWORD
                )
        );
    }


    @Test
    void rejectsUnknownAccountUsingDummyVerification() {

        when(identityRepository
                .findByIdentityTypeAndEmail(

                        IdentityType.STAFF,

                        EMAIL

                )).thenReturn(Optional.empty());


        assertInvalidCredentials(

                new StaffLoginRequest(
                        EMAIL,
                        PASSWORD
                )
        );


        verify(passwordService).matches(

                PASSWORD,

                DUMMY_HASH
        );


        verifyNoInteractions(credentialRepository);
    }


    @Test
    void rejectsMissingPasswordCredentials() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );


        when(credentialRepository.findById(identityId))
                .thenReturn(Optional.empty());


        assertInvalidCredentials(

                new StaffLoginRequest(
                        EMAIL,
                        PASSWORD
                )
        );


        verify(passwordService).matches(

                PASSWORD,

                DUMMY_HASH
        );
    }


    @Test
    void rejectsInvalidLoginIdentifier() {

        assertInvalidCredentials(

                new StaffLoginRequest(

                        "invalid-identifier",

                        PASSWORD
                )
        );


        verify(passwordService).matches(

                PASSWORD,

                DUMMY_HASH
        );


        verifyNoInteractions(identityRepository);

        verifyNoInteractions(credentialRepository);
    }


    @Test
    void rejectsMissingLoginRequest() {

        assertInvalidCredentials(null);

        verifyNoInteractions(identityRepository);

        verifyNoInteractions(credentialRepository);
    }


    @Test
    void rejectsInvalidStoredPasswordEncoding() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );


        when(passwordService.matches(

                PASSWORD,

                STORED_HASH

        )).thenThrow(

                new IllegalArgumentException(
                        "Unsupported password encoding"
                )
        );


        assertInvalidCredentials(

                new StaffLoginRequest(
                        EMAIL,
                        PASSWORD
                )
        );


        verify(passwordService).matches(

                PASSWORD,

                DUMMY_HASH
        );
    }


    @Test
    void rejectsMissingSubmittedPassword() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );

        when(passwordService.matches(
                null,
                STORED_HASH
        )).thenReturn(false);


        assertInvalidCredentials(

                new StaffLoginRequest(
                        EMAIL,
                        null
                )
        );
    }


    // -------------------------------------------------
    // Test helpers
    // -------------------------------------------------

    private void givenStaff(

            IdentityStatus status,

            boolean mustChangePassword
    ) {

        AuthIdentity identity =
                mock(AuthIdentity.class);

        PasswordCredential credential =
                mock(PasswordCredential.class);


        when(identity.getId())
                .thenReturn(identityId);

        when(identity.isStaff())
                .thenReturn(true);

        when(identity.getStatus())
                .thenReturn(status);


        when(credential.getPasswordHash())
                .thenReturn(STORED_HASH);

        when(credential.isMustChangePassword())
                .thenReturn(mustChangePassword);


        when(credential.getCredentialVersion())
                .thenReturn(
                        status == IdentityStatus.PENDING_ACTIVATION
                                ? 1L
                                : CREDENTIAL_VERSION
                );


        when(identityRepository
                .findByIdentityTypeAndEmail(

                        IdentityType.STAFF,

                        EMAIL

                )).thenReturn(
                Optional.of(identity)
        );


        when(identityRepository
                .findByIdentityTypeAndMobileNumber(

                        IdentityType.STAFF,

                        MOBILE

                )).thenReturn(
                Optional.of(identity)
        );


        when(credentialRepository.findById(identityId))
                .thenReturn(Optional.of(credential));


        when(passwordService.matches(

                PASSWORD,

                STORED_HASH

        )).thenReturn(true);
    }


    @Test
    void rejectsLoginWhenIpRateLimitExceeded() {

        doThrow(

                new AveraException(
                        AveraException.Kind.TOO_MANY_REQUESTS,
                        "STAFF_LOGIN_RATE_LIMITED",
                        "Too many authentication attempts."
                )

        ).when(rateLimiter).checkIp(CLIENT_ADDRESS);


        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(

                        CLIENT_ADDRESS,

                        new StaffLoginRequest(
                                EMAIL,
                                PASSWORD
                        )
                )
        );


        assertEquals(
                "STAFF_LOGIN_RATE_LIMITED",
                exception.getCode()
        );

        verifyNoInteractions(identityRepository);

        verifyNoInteractions(credentialRepository);
    }

    @Test
    void rejectsLoginWhenAccountRateLimitExceeded() {

        givenStaff(
                IdentityStatus.ACTIVE,
                false
        );


        doThrow(

                new AveraException(
                        AveraException.Kind.TOO_MANY_REQUESTS,
                        "STAFF_LOGIN_RATE_LIMITED",
                        "Too many authentication attempts."
                )

        ).when(rateLimiter).checkAccount(
                identityId,
                EMAIL
        );


        AveraException exception = assertThrows(

                AveraException.class,

                () -> authenticationService.authenticate(

                        CLIENT_ADDRESS,

                        new StaffLoginRequest(
                                EMAIL,
                                PASSWORD
                        )
                )
        );


        assertEquals(
                "STAFF_LOGIN_RATE_LIMITED",
                exception.getCode()
        );

        verifyNoInteractions(credentialRepository);

        verify(passwordService, never())
                .matches(any(), anyString());
    }

    private void assertInvalidCredentials(
            StaffLoginRequest request
    ) {

        AveraException exception = assertThrows(
                AveraException.class,
                () -> authenticationService.authenticate(CLIENT_ADDRESS,request)
        );

        assertEquals(
                "INVALID_CREDENTIALS",
                exception.getCode()
        );

        assertEquals(
                AveraException.Kind.UNAUTHORIZED,
                exception.getKind()
        );
    }
}