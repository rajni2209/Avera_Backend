package com.avera.common.internal.web;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.headers.Header;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;

@RestController
@RequestMapping("api/v1")
@Tag(
        name = "System",
        description = "Application availability endpoints"
)
public class SmokeController {

    @Operation(
            summary = "Check application availability",
            description = "Verifies that the AVERA REST API is reachable."
    )
    @ApiResponse(
            responseCode = "200",
            description = "Application is reachable",
            headers = @Header(
                    name = "X-Request-Id",
                    description = "Unique request correlation identifier"
            )
    )
    @GetMapping("ping")
    public Map<String,String> ping(){
        return Map.of(
                "service","avera-backend",
                "status","up"
        );
    }

}
