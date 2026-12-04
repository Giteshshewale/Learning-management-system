package com.lms.security.dto;

import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Access and refresh tokens returned after login or a successful token refresh.")
public class AuthResponse {

    @Schema(description = "Short-lived JWT access token.")
    private String accessToken;
    @Schema(description = "Opaque refresh token. The server stores only its hash.")
    private String refreshToken;
    @Schema(description = "Authorization scheme for the access token.", example = "Bearer")
    private String tokenType;

    public AuthResponse() {
    }

    public AuthResponse(String accessToken, String refreshToken, String tokenType) {
        this.accessToken = accessToken;
        this.refreshToken = refreshToken;
        this.tokenType = tokenType;
    }

    public String getAccessToken() {
        return accessToken;
    }

    public void setAccessToken(String accessToken) {
        this.accessToken = accessToken;
    }

    public String getRefreshToken() {
        return refreshToken;
    }

    public void setRefreshToken(String refreshToken) {
        this.refreshToken = refreshToken;
    }

    public String getTokenType() {
        return tokenType;
    }

    public void setTokenType(String tokenType) {
        this.tokenType = tokenType;
    }
}
