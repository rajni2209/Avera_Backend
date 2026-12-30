package com.avera;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;

import org.springframework.http.MediaType;

import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "avera.auth.otp.http-enabled=false"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class OtpHttpDisabledIntegrationTest {

    @Autowired
    private MockMvc mockMvc;


    @Test
    void deniesOtpRequestWhenEndpointsAreDisabled()
            throws Exception {

        mockMvc.perform(

                        post(
                                "/api/v1/auth/customer/otp/request"
                        )

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "mobileNumber": "+12025550180"
                                        }
                                        """)
                )

                .andExpect(status().isUnauthorized());
    }


    @Test
    void deniesOtpVerificationWhenEndpointsAreDisabled()
            throws Exception {

        mockMvc.perform(

                        post(
                                "/api/v1/auth/customer/otp/verify"
                        )

                                .contentType(
                                        MediaType.APPLICATION_JSON
                                )

                                .content("""
                                        {
                                            "challengeId": "550e8400-e29b-41d4-a716-446655440000",
                                            "otp": "012345"
                                        }
                                        """)
                )

                .andExpect(status().isUnauthorized());
    }
}