package com.avera;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.user;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class SecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void allowsPublicPingEndpoint() throws Exception {

        mockMvc.perform(get("/api/v1/ping"))
                .andExpect(status().isOk())
                .andExpect(header().exists("X-Request-Id"))
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void allowsPublicHealthEndpoint() throws Exception {

        mockMvc.perform(get("/actuator/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"));
    }

    @Test
    void rejectsUnauthenticatedRequest() throws Exception {

        mockMvc.perform(get("/api/v1/customers"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string(
                        "WWW-Authenticate", "Bearer"
                ))
                .andExpect(content().contentTypeCompatibleWith(
                        MediaType.APPLICATION_PROBLEM_JSON
                ))
                .andExpect(jsonPath("$.code")
                        .value("AUTHENTICATION_REQUIRED"))
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void deniesAuthenticatedRequestByDefault() throws Exception {

        mockMvc.perform(get("/api/v1/customers")
                        .with(user("test-user")))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code")
                        .value("ACCESS_DENIED"))
                .andExpect(jsonPath("$.status").value(403));
    }

    @Test
    void rejectsUnapprovedPostRequests() throws Exception {

        mockMvc.perform(post("/api/v1/bills")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{}"))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void includesRequestIdInSecurityError() throws Exception {

        var result = mockMvc
                .perform(get("/api/v1/customers"))
                .andDo(print())
                .andExpect(status().isUnauthorized())
                .andExpect(header().exists("X-Request-Id"))
                .andReturn();

        String requestId = result.getResponse()
                .getHeader("X-Request-Id");

        assertNotNull(requestId);

        assertEquals(
                requestId,
                result.getRequest().getAttribute("requestId")
        );

        assertDoesNotThrow(
                () -> UUID.fromString(requestId)
        );

        jsonPath("$.requestId")
                .value(requestId)
                .match(result);
    }

    @Test
    void doesNotCreateHttpSession() throws Exception {

        var result = mockMvc
                .perform(get("/api/v1/customers"))
                .andExpect(status().isUnauthorized())
                .andReturn();

        assertNull(result.getRequest().getSession(false));
    }

    @Test
    void protectsActuatorInfo() throws Exception {

        mockMvc.perform(get("/actuator/info"))
                .andExpect(status().isUnauthorized());
    }
}