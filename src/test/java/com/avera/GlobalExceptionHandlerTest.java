package com.avera;

import com.avera.common.api.AveraException;
import com.avera.common.internal.web.GlobalExceptionHandler;
import com.avera.common.internal.web.RequestCorrelationFilter;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.*;

import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

class GlobalExceptionHandlerTest {

    private MockMvc mockMvc;

    @BeforeEach
    void setUp() {
        mockMvc = MockMvcBuilders
                .standaloneSetup(new TestController())
                .setControllerAdvice(
                        new GlobalExceptionHandler()
                )
                .addFilters(new RequestCorrelationFilter())
                .build();
    }

    @Test
    void handlesBusinessException() throws Exception {

        mockMvc.perform(get("/test/not-found"))
                .andExpect(status().isNotFound())
                .andExpect(jsonPath("$.code")
                        .value("RESOURCE_NOT_FOUND"))
                .andExpect(jsonPath("$.status").value(404));
    }

    @Test
    void handlesValidationFailure() throws Exception {

        mockMvc.perform(post("/test/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"name": ""}
                                """))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code")
                        .value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.errors[0].field")
                        .value("name"));
    }

    @Test
    void handlesMalformedJson() throws Exception {

        mockMvc.perform(post("/test/validate")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code")
                        .value("MALFORMED_REQUEST"));
    }

    @Test
    void hidesUnexpectedExceptionDetails() throws Exception {

        mockMvc.perform(get("/test/unexpected"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code")
                        .value("INTERNAL_SERVER_ERROR"))
                .andExpect(jsonPath("$.detail")
                        .value("An unexpected error occurred."));
    }

    @RestController
    static class TestController {

        @GetMapping("/test/not-found")
        void notFound() {
            throw new AveraException(
                    AveraException.Kind.NOT_FOUND,
                    "RESOURCE_NOT_FOUND",
                    "Resource was not found."
            );
        }

        @PostMapping("/test/validate")
        void validate(
                @Valid @RequestBody TestRequest request
        ) {
        }

        @GetMapping("/test/unexpected")
        void unexpected() {
            throw new IllegalStateException(
                    "Internal implementation details"
            );
        }
    }


    @Test
    void generatesRequestId() throws Exception {

        var result = mockMvc.perform(get("/test/not-found"))
                .andDo(print())
                .andExpect(status().isNotFound())
                .andExpect(header().exists("X-Request-Id"))
                .andReturn();

        String requestId = result.getResponse()
                .getHeader("X-Request-Id");

        assertNotNull(requestId);

        assertDoesNotThrow(() -> UUID.fromString(requestId));

        jsonPath("$.requestId")
                .value(requestId)
                .match(result);
    }

    @Test
    void generatesUniqueRequestIds() throws Exception {

        String firstRequestId =
                mockMvc.perform(get("/test/not-found"))
                        .andReturn()
                        .getResponse()
                        .getHeader("X-Request-Id");

        String secondRequestId =
                mockMvc.perform(get("/test/not-found"))
                        .andReturn()
                        .getResponse()
                        .getHeader("X-Request-Id");

        assertNotNull(firstRequestId);
        assertNotNull(secondRequestId);

        assertNotEquals(firstRequestId, secondRequestId);
    }

    @Test
    void clearsMdcAfterRequest() throws Exception {

        MDC.remove("requestId");

        mockMvc.perform(get("/test/unexpected"))
                .andExpect(status().isInternalServerError());

        assertNull(MDC.get("requestId"));
    }

    @Test
    void generatesServerControlledRequestId() throws Exception {

        String requestId = mockMvc
                .perform(get("/test/not-found")
                        .header("X-Request-Id", "untrusted-id"))
                .andReturn()
                .getResponse()
                .getHeader("X-Request-Id");

        assertNotNull(requestId);
        assertNotEquals("untrusted-id", requestId);

        assertDoesNotThrow(() -> UUID.fromString(requestId));
    }

    record TestRequest(@NotBlank String name) {
    }
}