package com.lms.security.dto;

import java.time.Instant;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Standard error response returned by API and Spring Security handlers.")
public record ApiErrorResponse(
        @Schema(description = "Time the error was generated.")
        Instant timestamp,
        @Schema(description = "HTTP status code.", example = "401")
        int status,
        @Schema(description = "HTTP status label.", example = "Unauthorized")
        String error,
        @Schema(description = "Safe client-facing error description.")
        String message,
        @Schema(description = "Request path that produced the error.", example = "/api/me")
        String path) {
}
