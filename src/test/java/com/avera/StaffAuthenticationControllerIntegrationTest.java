package com.avera;

import com.avera.auth.api.AccessToken;
import com.avera.auth.api.IdentityStatus;

import com.avera.auth.internal.dto.*;
import com.avera.auth.internal.jwt.JwtTokenService;
import com.avera.auth.internal.service.StaffAuthenticationService;
import com.avera.auth.internal.service.StaffPasswordChangeService;

import com.avera.common.api.AveraException;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;

import java.net.InetAddress;
import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "avera.auth.staff-login.http-enabled=true"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class StaffAuthenticationControllerIntegrationTest {

    private static final String LOGIN_URL =
            "/api/v1/auth/staff/login";

    private static final String CHANGE_URL =
            "/api/v1/auth/staff/password/change";

    private static final UUID IDENTITY_ID =
            UUID.randomUUID();

    private static final Instant NOW =
            Instant.parse("2026-12-31T10:00:00Z");

    private static final String ACCESS_TOKEN =
            "mock-staff-access-token";

    private static final String LOGIN_JSON = """
            {
                "identifier": "manager@example.test",
                "password": "River@82"
            }
            """;

    private static final String CHANGE_JSON = """
            {
                "identifier": "manager@example.test",
                "currentPassword": "TempPassword82",
                "newPassword": "River@82"
            }
            """;


    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private StaffAuthenticationService authenticationService;

    @MockitoBean
    private StaffPasswordChangeService passwordChangeService;

    @MockitoBean
    private JwtTokenService tokenService;


    // TEST 1: Permanent password login.

    @Test
    void acceptsValidStaffLogin() throws Exception {

        mockLogin(
                StaffAuthenticationStatus.PASSWORD_VERIFIED
        );


        when(tokenService.issueForStaff(

                any(StaffAuthenticationResult.class)

        )).thenReturn(

                new AccessToken(

                        ACCESS_TOKEN,

                        NOW,

                        NOW.plusSeconds(900),

                        900
                )
        );


        login()

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("PASSWORD_VERIFIED"))

                .andExpect(jsonPath("$.mustChangePassword")
                        .value(false))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(false))

                .andExpect(jsonPath("$.identityId")
                        .doesNotExist())

                .andExpect(jsonPath("$.accessToken")
                        .value(ACCESS_TOKEN))

                .andExpect(jsonPath("$.tokenType")
                        .value("Bearer"))

                .andExpect(jsonPath("$.expiresIn")
                        .value(900))

                .andExpect(jsonPath("$.refreshToken")
                        .doesNotExist())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ))

                .andExpect(result ->
                        assertNull(
                                result.getRequest()
                                        .getSession(false)
                        )
                );


        verify(authenticationService).authenticate(

                eq(InetAddress.getByName("127.0.0.1")),

                eq(new StaffLoginRequest(
                        "manager@example.test",
                        "River@82"
                ))
        );


        verify(tokenService).issueForStaff(

                new StaffAuthenticationResult(

                        IDENTITY_ID,

                        StaffAuthenticationStatus.PASSWORD_VERIFIED,

                        NOW
                )
        );
    }


    // TEST 2: Temporary password login.

    @Test
    void requiresMandatoryPasswordChange() throws Exception {

        mockLogin(
                StaffAuthenticationStatus.PASSWORD_CHANGE_REQUIRED
        );


        login()

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("PASSWORD_CHANGE_REQUIRED"))

                .andExpect(jsonPath("$.mustChangePassword")
                        .value(true))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(false))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist())

                .andExpect(jsonPath("$.tokenType")
                        .doesNotExist())

                .andExpect(jsonPath("$.expiresIn")
                        .doesNotExist())

                .andExpect(jsonPath("$.refreshToken")
                        .doesNotExist())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));


        verifyNoInteractions(tokenService);
    }


    // TEST 3: Successful password change.

    @Test
    void changesPasswordSuccessfully() throws Exception {

        when(passwordChangeService.changePassword(

                any(InetAddress.class),

                any(StaffPasswordChangeRequest.class)

        )).thenReturn(

                new StaffPasswordChangeResult(

                        IDENTITY_ID,

                        IdentityStatus.ACTIVE,

                        false,

                        NOW
                )
        );


        changePassword()

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("PASSWORD_CHANGED"))

                .andExpect(jsonPath("$.accountStatus")
                        .value("ACTIVE"))

                .andExpect(jsonPath("$.mustChangePassword")
                        .value(false))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(false))

                .andExpect(jsonPath("$.identityId")
                        .doesNotExist())

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist())

                .andExpect(jsonPath("$.refreshToken")
                        .doesNotExist())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));


        verifyNoInteractions(tokenService);
    }


    // TEST 4: Incorrect credentials.

    @Test
    void rejectsInvalidCredentials() throws Exception {

        mockLoginFailure(

                AveraException.Kind.UNAUTHORIZED,

                "INVALID_CREDENTIALS"
        );


        login()

                .andExpect(status().isUnauthorized())

                .andExpect(jsonPath("$.code")
                        .value("INVALID_CREDENTIALS"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(tokenService);
    }


    // TEST 5: Redis rate limit exceeded.

    @Test
    void rejectsRateLimitedLogin() throws Exception {

        mockLoginFailure(

                AveraException.Kind.TOO_MANY_REQUESTS,

                "STAFF_LOGIN_RATE_LIMITED"
        );


        login()

                .andExpect(status().isTooManyRequests())

                .andExpect(jsonPath("$.code")
                        .value("STAFF_LOGIN_RATE_LIMITED"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(tokenService);
    }


    // TEST 6: Redis unavailable.

    @Test
    void rejectsLoginWhenRedisIsUnavailable()
            throws Exception {

        mockLoginFailure(

                AveraException.Kind.SERVICE_UNAVAILABLE,

                "STAFF_AUTH_SERVICE_UNAVAILABLE"
        );


        login()

                .andExpect(status().isServiceUnavailable())

                .andExpect(jsonPath("$.code")
                        .value("STAFF_AUTH_SERVICE_UNAVAILABLE"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(tokenService);
    }


    // TEST 7: Oversized request password.

    @Test
    void rejectsOversizedPassword() throws Exception {

        String json = """
                {
                    "identifier": "manager@example.test",
                    "password": "%s"
                }
                """.formatted("a".repeat(257));


        mockMvc.perform(

                        post(LOGIN_URL)

                                .with(request -> {

                                    request.setRemoteAddr("127.0.0.1");

                                    return request;
                                })

                                .contentType("application/json")

                                .content(json)
                )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("VALIDATION_FAILED"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(authenticationService);

        verifyNoInteractions(tokenService);
    }


    // TEST 8: Reject remote client and spoofed IP header.

    @Test
    void rejectsNonLoopbackLogin() throws Exception {

        mockMvc.perform(

                        post(LOGIN_URL)

                                .with(request -> {

                                    request.setRemoteAddr("203.0.113.20");

                                    return request;
                                })

                                .header(
                                        "X-Forwarded-For",
                                        "127.0.0.1"
                                )

                                .contentType("application/json")

                                .content(LOGIN_JSON)
                )

                .andExpect(status().isForbidden())

                .andExpect(jsonPath("$.code")
                        .value("LOCAL_AUTH_ACCESS_REQUIRED"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(authenticationService);

        verifyNoInteractions(tokenService);
    }


    // TEST 9: GET is not permitted.

    @Test
    void rejectsGetLoginRequest() throws Exception {

        mockMvc.perform(get(LOGIN_URL))

                .andExpect(status().isUnauthorized());


        verifyNoInteractions(authenticationService);

        verifyNoInteractions(tokenService);
    }


    // TEST 10: New password violates policy.

    @Test
    void rejectsInvalidNewPassword() throws Exception {

        when(passwordChangeService.changePassword(

                any(InetAddress.class),

                any(StaffPasswordChangeRequest.class)

        )).thenThrow(

                new AveraException(

                        AveraException.Kind.BAD_REQUEST,

                        "INVALID_PASSWORD",

                        "Invalid new password."
                )
        );


        changePassword()

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("INVALID_PASSWORD"))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(tokenService);
    }


    // TEST 11: Unauthorized staff creation.

    @Test
    void rejectsUnauthenticatedStaffCreation() throws Exception {

        mockMvc.perform(

                        post("/api/v1/auth/staff/accounts")

                                .contentType("application/json")

                                .content("""
                                        {
                                            "email": "new@example.test",
                                            "roleCode": "ADMIN"
                                        }
                                        """)
                )

                .andExpect(status().isUnauthorized());


        verifyNoInteractions(tokenService);
    }


    // TEST 12: Unauthorized administrator password reset.

    @Test
    void rejectsUnauthenticatedAdministratorPasswordReset()
            throws Exception {

        mockMvc.perform(

                        post("/api/v1/auth/staff/password/reset")

                                .contentType("application/json")

                                .content("""
                                        {
                                            "identityId": "%s"
                                        }
                                        """.formatted(UUID.randomUUID()))
                )

                .andExpect(status().isUnauthorized());


        verifyNoInteractions(tokenService);
    }


    // TEST 13: Malformed JSON.

    @Test
    void rejectsMalformedLoginJson() throws Exception {

        mockMvc.perform(

                        post(LOGIN_URL)

                                .with(request -> {

                                    request.setRemoteAddr("127.0.0.1");

                                    return request;
                                })

                                .contentType("application/json")

                                .content("""
                                        {
                                            "identifier":
                                        """)
                )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(authenticationService);

        verifyNoInteractions(tokenService);
    }


    // TEST 14: Password redaction in validation errors.

    @Test
    void doesNotExposePasswordInValidationError()
            throws Exception {

        String oversizedPassword =
                "SensitiveTestPassword".repeat(15);


        String json = """
                {
                    "identifier": "manager@example.test",
                    "password": "%s"
                }
                """.formatted(oversizedPassword);


        mockMvc.perform(

                        post(LOGIN_URL)

                                .with(request -> {

                                    request.setRemoteAddr("127.0.0.1");

                                    return request;
                                })

                                .contentType("application/json")

                                .content(json)
                )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("VALIDATION_FAILED"))

                .andExpect(content().string(
                        not(containsString(oversizedPassword))
                ))

                .andExpect(jsonPath("$.accessToken")
                        .doesNotExist());


        verifyNoInteractions(authenticationService);

        verifyNoInteractions(tokenService);
    }


    // -------------------------------------------------
    // Helpers
    // -------------------------------------------------

    private void mockLogin(
            StaffAuthenticationStatus status
    ) {

        when(authenticationService.authenticate(

                any(InetAddress.class),

                any(StaffLoginRequest.class)

        )).thenReturn(

                new StaffAuthenticationResult(

                        IDENTITY_ID,

                        status,

                        NOW
                )
        );
    }


    private void mockLoginFailure(

            AveraException.Kind kind,

            String code
    ) {

        when(authenticationService.authenticate(

                any(InetAddress.class),

                any(StaffLoginRequest.class)

        )).thenThrow(

                new AveraException(
                        kind,
                        code,
                        "Authentication request rejected."
                )
        );
    }


    private ResultActions login() throws Exception {

        return mockMvc.perform(

                post(LOGIN_URL)

                        .with(request -> {

                            request.setRemoteAddr("127.0.0.1");

                            return request;
                        })

                        .contentType("application/json")

                        .content(LOGIN_JSON)
        );
    }


    private ResultActions changePassword() throws Exception {

        return mockMvc.perform(

                post(CHANGE_URL)

                        .with(request -> {

                            request.setRemoteAddr("127.0.0.1");

                            return request;
                        })

                        .contentType("application/json")

                        .content(CHANGE_JSON)
        );
    }
}