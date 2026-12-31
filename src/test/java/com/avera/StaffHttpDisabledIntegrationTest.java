package com.avera;

import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest(properties = {

        "avera.auth.staff-login.http-enabled=false"
})
@AutoConfigureMockMvc
@ActiveProfiles("test")
class StaffHttpDisabledIntegrationTest {

    @Autowired
    private MockMvc mockMvc;


    @Test
    void rejectsLoginWhenHttpDisabled() throws Exception {

        mockMvc.perform(

                        post("/api/v1/auth/staff/login")

                                .contentType("application/json")

                                .content("""
                                {
                                    "identifier": "manager@example.test",
                                    "password": "River@82"
                                }
                                """)
                )

                .andExpect(status().isUnauthorized());
    }


    @Test
    void rejectsPasswordChangeWhenHttpDisabled()
            throws Exception {

        mockMvc.perform(

                        post("/api/v1/auth/staff/password/change")

                                .contentType("application/json")

                                .content("""
                                {
                                    "identifier": "manager@example.test",
                                    "currentPassword": "TempPassword82",
                                    "newPassword": "River@82"
                                }
                                """)
                )

                .andExpect(status().isUnauthorized());
    }
}