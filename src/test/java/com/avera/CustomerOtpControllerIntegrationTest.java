package com.avera;

import com.avera.auth.api.SessionTokens;
import com.avera.auth.api.CustomerAccessTokenIssuer;
import com.avera.auth.api.CustomerAuthenticationResult;
import com.avera.auth.internal.otp.OtpRequestReceipt;
import com.avera.auth.internal.otp.OtpService;

import com.avera.customer.internal.dto.CustomerLoginResult;
import com.avera.customer.internal.service.CustomerLoginService;

import com.avera.common.api.AveraException;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

import org.springframework.http.MediaType;

import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.net.InetAddress;
import java.time.Instant;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.mockito.Mockito.*;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {
        "avera.auth.otp.http-enabled=true"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class CustomerOtpControllerIntegrationTest {

    private static final String REQUEST_URL =
            "/api/v1/auth/customer/otp/request";

    private static final String VERIFY_URL =
            "/api/v1/auth/customer/otp/verify";

    private static final String MOBILE =
            "+12025550180";

    private static final String OTP =
            "012345";


    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private OtpService otpService;

    @MockitoBean
    private CustomerLoginService customerLoginService;

    @MockitoBean
    private CustomerAccessTokenIssuer customerAccessTokenIssuer;

    private static final String TEST_TOKEN =
            "mock-access-token";

    private static final String TEST_REFRESH_TOKEN =
            "avrt_" + "a".repeat(43);

    private static final UUID TEST_SESSION_ID =
            UUID.randomUUID();


    private CustomerAuthenticationResult authenticationFor(
            CustomerLoginResult result
    ) {

        return new CustomerAuthenticationResult(
                result.identityId(),
                result.newCustomer(),
                result.authenticatedAt()
        );
    }


    private void stubToken(CustomerLoginResult result) {

        Instant now = Instant.now();

        when(customerAccessTokenIssuer.issueForCustomer(
                eq(authenticationFor(result)),
                isNull()
        )).thenReturn(
                new SessionTokens(
                        TEST_SESSION_ID,
                        TEST_TOKEN,
                        TEST_REFRESH_TOKEN,
                        "Bearer",
                        600L,
                        now.plusSeconds(3600),
                        now.plusSeconds(86400)
                )
        );
    }


    @Test
    void requestsOtpSuccessfully() throws Exception {

        UUID challengeId = UUID.randomUUID();

        OtpRequestReceipt receipt =
                new OtpRequestReceipt(

                        challengeId,

                        Instant.now().plusSeconds(300),

                        60,

                        OtpRequestReceipt.DeliveryStatus.SIMULATED
                );


        when(otpService.requestCustomerOtp(

                eq(MOBILE),

                any(InetAddress.class)

        )).thenReturn(receipt);


        mockMvc.perform(

                        post(REQUEST_URL)

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": "%s"
                                        }
                                        """.formatted(MOBILE))
                )

                .andExpect(status().isAccepted())

                .andExpect(jsonPath("$.challengeId")
                        .value(challengeId.toString()))

                .andExpect(jsonPath("$.expiresAt")
                        .exists())

                .andExpect(jsonPath("$.resendCooldownSeconds")
                        .value(60))

                .andExpect(jsonPath("$.deliveryStatus")
                        .value("SIMULATED"))

                .andExpect(jsonPath("$.otp")
                        .doesNotExist())

                .andExpect(jsonPath("$.otpHash")
                        .doesNotExist())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));


        verify(otpService).requestCustomerOtp(

                eq(MOBILE),

                any(InetAddress.class)
        );
    }


    @Test
    void rejectsBlankMobileNumber() throws Exception {

        mockMvc.perform(

                        post(REQUEST_URL)

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": ""
                                        }
                                        """)
                )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("VALIDATION_FAILED"));


        verifyNoInteractions(otpService);
    }


    @Test
    void rejectsRequestDuringResendCooldown()
            throws Exception {

        when(otpService.requestCustomerOtp(

                anyString(),

                any(InetAddress.class)

        )).thenThrow(

                new AveraException(

                        AveraException.Kind.TOO_MANY_REQUESTS,

                        "OTP_RESEND_COOLDOWN",

                        "Please wait before requesting another OTP."
                )
        );


        mockMvc.perform(

                        post(REQUEST_URL)

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": "%s"
                                        }
                                        """.formatted(MOBILE))
                )

                .andExpect(status().isTooManyRequests())

                .andExpect(jsonPath("$.code")
                        .value("OTP_RESEND_COOLDOWN"))

                .andExpect(header()
                        .exists("X-Request-Id"));
    }


    @Test
    void returnsServiceUnavailableWhenRedisFails()
            throws Exception {

        when(otpService.requestCustomerOtp(

                anyString(),

                any(InetAddress.class)

        )).thenThrow(

                new AveraException(

                        AveraException.Kind.SERVICE_UNAVAILABLE,

                        "OTP_SERVICE_UNAVAILABLE",

                        "Authentication is temporarily unavailable."
                )
        );


        mockMvc.perform(

                        post(REQUEST_URL)

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": "%s"
                                        }
                                        """.formatted(MOBILE))
                )

                .andExpect(status().isServiceUnavailable())

                .andExpect(jsonPath("$.code")
                        .value("OTP_SERVICE_UNAVAILABLE"));
    }


    @Test
    void verifiesOtpAndRegistersNewCustomer()
            throws Exception {

        UUID challengeId = UUID.randomUUID();

        CustomerLoginResult loginResult =
                new CustomerLoginResult(
                        UUID.randomUUID(),
                        UUID.randomUUID(),
                        true,
                        false,
                        Instant.now()
                );

        when(customerLoginService.login(
                eq(challengeId),
                eq(OTP),
                any(InetAddress.class)
        )).thenReturn(loginResult);

        stubToken(loginResult);

        mockMvc.perform(
                        post(VERIFY_URL)
                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )
                                .content("""
                                    {
                                        "challengeId": "%s",
                                        "otp": "%s"
                                    }
                                    """.formatted(
                                        challengeId,
                                        OTP
                                ))
                )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("OTP_VERIFIED"))

                .andExpect(jsonPath("$.newCustomer")
                        .value(true))

                .andExpect(jsonPath("$.profileCompleted")
                        .value(false))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(true))

                .andExpect(jsonPath("$.sessionId")
                        .value(TEST_SESSION_ID.toString()))

                .andExpect(jsonPath("$.accessToken")
                        .value(TEST_TOKEN))

                .andExpect(jsonPath("$.refreshToken")
                        .value(TEST_REFRESH_TOKEN))

                .andExpect(jsonPath("$.tokenType")
                        .value("Bearer"))

                .andExpect(jsonPath("$.expiresIn")
                        .value(600))

                .andExpect(jsonPath("$.idleExpiresAt")
                        .exists())

                .andExpect(jsonPath("$.absoluteExpiresAt")
                        .exists())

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

        verify(customerAccessTokenIssuer)
                .issueForCustomer(
                        authenticationFor(loginResult),
                        null
                );

        verify(customerLoginService).login(
                eq(challengeId),
                eq(OTP),
                any(InetAddress.class)
        );
    }


    @Test
    void verifiesExistingCustomer() throws Exception {

        UUID challengeId = UUID.randomUUID();

        CustomerLoginResult loginResult =
                new CustomerLoginResult(
                        UUID.randomUUID(),
                        UUID.randomUUID(),
                        false,
                        true,
                        Instant.now()
                );

        when(customerLoginService.login(
                eq(challengeId),
                eq(OTP),
                any(InetAddress.class)
        )).thenReturn(loginResult);

        stubToken(loginResult);

        mockMvc.perform(
                        post(VERIFY_URL)
                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )
                                .content("""
                                    {
                                        "challengeId": "%s",
                                        "otp": "%s"
                                    }
                                    """.formatted(
                                        challengeId,
                                        OTP
                                ))
                )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.status")
                        .value("OTP_VERIFIED"))

                .andExpect(jsonPath("$.newCustomer")
                        .value(false))

                .andExpect(jsonPath("$.profileCompleted")
                        .value(true))

                .andExpect(jsonPath("$.sessionIssued")
                        .value(true))

                .andExpect(jsonPath("$.sessionId")
                        .value(TEST_SESSION_ID.toString()))

                .andExpect(jsonPath("$.accessToken")
                        .value(TEST_TOKEN))

                .andExpect(jsonPath("$.refreshToken")
                        .value(TEST_REFRESH_TOKEN))

                .andExpect(jsonPath("$.tokenType")
                        .value("Bearer"))

                .andExpect(jsonPath("$.expiresIn")
                        .value(600))

                .andExpect(jsonPath("$.idleExpiresAt")
                        .exists())

                .andExpect(jsonPath("$.absoluteExpiresAt")
                        .exists())

                .andExpect(header().string(
                        "Cache-Control",
                        containsString("no-store")
                ));

        verify(customerAccessTokenIssuer)
                .issueForCustomer(
                        authenticationFor(loginResult),
                        null
                );
    }


    @Test
    void rejectsInvalidOtp() throws Exception {

        UUID challengeId = UUID.randomUUID();


        when(customerLoginService.login(

                eq(challengeId),

                eq(OTP),

                any(InetAddress.class)

        )).thenThrow(

                new AveraException(

                        AveraException.Kind.BAD_REQUEST,

                        "OTP_INVALID_OR_EXPIRED",

                        "The OTP is invalid or has expired."
                )
        );


        mockMvc.perform(

                        post(VERIFY_URL)

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "challengeId": "%s",
                                            "otp": "%s"
                                        }
                                        """.formatted(
                                        challengeId,
                                        OTP
                                ))
                )

                .andExpect(status().isBadRequest())

                .andExpect(jsonPath("$.code")
                        .value("OTP_INVALID_OR_EXPIRED"))
                .andExpect(jsonPath("$.accessToken").doesNotExist());

        verifyNoInteractions(customerAccessTokenIssuer);
    }


    @Test
    void rejectsDisabledCustomer() throws Exception {

        UUID challengeId = UUID.randomUUID();


        when(customerLoginService.login(

                eq(challengeId),

                eq(OTP),

                any(InetAddress.class)

        )).thenThrow(

                new AveraException(

                        AveraException.Kind.FORBIDDEN,

                        "CUSTOMER_ACCOUNT_UNAVAILABLE",

                        "This customer account is unavailable."
                )
        );


        mockMvc.perform(

                        post(VERIFY_URL)

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "challengeId": "%s",
                                            "otp": "%s"
                                        }
                                        """.formatted(
                                        challengeId,
                                        OTP
                                ))
                )

                .andExpect(status().isForbidden())

                .andExpect(jsonPath("$.code")
                        .value("CUSTOMER_ACCOUNT_UNAVAILABLE"))
                .andExpect(jsonPath("$.accessToken").doesNotExist());

        verifyNoInteractions(customerAccessTokenIssuer);
    }


    @Test
    void ignoresUntrustedForwardedIpHeader()
            throws Exception {

        InetAddress loopback =
                InetAddress.getByName("127.0.0.1");


        when(otpService.requestCustomerOtp(

                eq(MOBILE),

                eq(loopback)

        )).thenReturn(

                new OtpRequestReceipt(

                        UUID.randomUUID(),

                        Instant.now().plusSeconds(300),

                        60,

                        OtpRequestReceipt.DeliveryStatus.SIMULATED
                )
        );


        mockMvc.perform(

                        post(REQUEST_URL)

                                .with(request -> {

                                    request.setRemoteAddr(
                                            "127.0.0.1"
                                    );

                                    return request;
                                })

                                .header(
                                        "X-Forwarded-For",
                                        "192.0.2.99"
                                )

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": "%s"
                                        }
                                        """.formatted(MOBILE))
                )

                .andExpect(status().isAccepted());


        verify(otpService).requestCustomerOtp(

                MOBILE,

                loopback
        );
    }


    @Test
    void rejectsNonLoopbackClient() throws Exception {

        mockMvc.perform(

                        post(REQUEST_URL)

                                .with(request -> {

                                    request.setRemoteAddr(
                                            "192.0.2.50"
                                    );

                                    return request;
                                })

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": "%s"
                                        }
                                        """.formatted(MOBILE))
                )

                .andExpect(status().isForbidden())

                .andExpect(jsonPath("$.code")
                        .value("LOCAL_AUTH_ACCESS_REQUIRED"));


        verifyNoInteractions(otpService);
    }


    @Test
    void rejectsGetRequestToOtpEndpoint()
            throws Exception {

        mockMvc.perform(get(REQUEST_URL))

                .andExpect(status().isUnauthorized());


        verifyNoInteractions(otpService);
    }


    @Test
    void keepsProtectedCustomerApiInaccessible()
            throws Exception {

        mockMvc.perform(
                        get("/api/v1/me/profile")
                )

                .andExpect(status().isUnauthorized());
    }

    @Test
    void forwardsDeviceNameToSessionIssuer()
            throws Exception {

        UUID challengeId = UUID.randomUUID();

        String deviceName = "Customer Android Phone";

        Instant now = Instant.now();

        CustomerLoginResult loginResult =
                new CustomerLoginResult(
                        UUID.randomUUID(),
                        UUID.randomUUID(),
                        false,
                        true,
                        now
                );

        when(customerLoginService.login(
                eq(challengeId),
                eq(OTP),
                any(InetAddress.class)
        )).thenReturn(loginResult);

        when(customerAccessTokenIssuer.issueForCustomer(
                authenticationFor(loginResult),
                deviceName
        )).thenReturn(
                new SessionTokens(
                        TEST_SESSION_ID,
                        TEST_TOKEN,
                        TEST_REFRESH_TOKEN,
                        "Bearer",
                        600L,
                        now.plusSeconds(3600),
                        now.plusSeconds(86400)
                )
        );

        mockMvc.perform(
                        post(VERIFY_URL)
                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )
                                .content("""
                                    {
                                        "challengeId": "%s",
                                        "otp": "%s",
                                        "deviceName": "%s"
                                    }
                                    """.formatted(
                                        challengeId,
                                        OTP,
                                        deviceName
                                ))
                )

                .andExpect(status().isOk())

                .andExpect(jsonPath("$.sessionIssued")
                        .value(true))

                .andExpect(jsonPath("$.sessionId")
                        .value(TEST_SESSION_ID.toString()));

        verify(customerAccessTokenIssuer)
                .issueForCustomer(
                        authenticationFor(loginResult),
                        deviceName
                );
    }
}
