package com.lms.security.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Refresh token to rotate or revoke.")
public class RefreshTokenRequest {

    @Schema(description = "Opaque refresh token returned by login or refresh.", maxLength = 512,
            requiredMode = Schema.RequiredMode.REQUIRED)
    @NotBlank(message = "Refresh token is required.")
    @Size(max = 512, message = "Refresh token must not exceed 512 characters.")
    private String refreshToken;

    public RefreshTokenRequest() {
    }

    public RefreshTokenRequest(String refreshToken) {
        this.refreshToken = refreshToken;
    }

    public String getRefreshToken() {
        return refreshToken;
    }

    public void setRefreshToken(String refreshToken) {
        this.refreshToken = refreshToken;
    }
}
