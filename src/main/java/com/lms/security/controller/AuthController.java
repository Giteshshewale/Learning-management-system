package com.lms.security.controller;

import com.lms.security.dto.AuthResponse;
import com.lms.security.dto.LoginRequest;
import com.lms.security.dto.MessageResponse;
import com.lms.security.dto.RefreshTokenRequest;
import com.lms.security.dto.RegisterRequest;
import com.lms.security.dto.UserResponse;
import com.lms.security.service.AuthService;
import jakarta.validation.Valid;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
@Tag(name = "Authentication", description = "Public account registration and token operations.")
public class AuthController {

    private final AuthService authService;

    public AuthController(AuthService authService) {
        this.authService = authService;
    }

    @PostMapping("/auth/register")
    @Operation(summary = "Register a student account", description = "Creates a new account with the STUDENT role. This endpoint is public.")
    @ApiResponses({
            @ApiResponse(responseCode = "201", description = "Account created."),
            @ApiResponse(responseCode = "400", description = "Request validation failed."),
            @ApiResponse(responseCode = "409", description = "An account already uses this email.")
    })
    public ResponseEntity<UserResponse> register(@Valid @RequestBody RegisterRequest request) {
        return ResponseEntity.status(HttpStatus.CREATED).body(authService.register(request));
    }

    @PostMapping("/auth/login")
    @Operation(summary = "Log in", description = "Authenticates by email and password, then returns a 15-minute access token and a refresh token. This endpoint is public.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Authentication succeeded."),
            @ApiResponse(responseCode = "400", description = "Request validation failed."),
            @ApiResponse(responseCode = "401", description = "Credentials are invalid."),
            @ApiResponse(responseCode = "403", description = "The account is disabled."),
            @ApiResponse(responseCode = "423", description = "The account is temporarily locked.")
    })
    public AuthResponse login(@Valid @RequestBody LoginRequest request) {
        return authService.login(request);
    }

    @PostMapping("/auth/refresh")
    @Operation(summary = "Refresh access token", description = "Validates and rotates a refresh token, returning a new access and refresh token pair. This endpoint is public.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Tokens refreshed."),
            @ApiResponse(responseCode = "400", description = "Request validation failed."),
            @ApiResponse(responseCode = "401", description = "Refresh token is invalid, expired, or revoked.")
    })
    public AuthResponse refresh(@Valid @RequestBody RefreshTokenRequest request) {
        return authService.refresh(request.getRefreshToken());
    }

    @PostMapping("/auth/logout")
    @Operation(summary = "Log out", description = "Revokes the refresh token supplied in the request body. Do not send the access token here. This endpoint is public so it can be called when the access token has expired.")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "The refresh token was revoked (repeated logout is safe)."),
            @ApiResponse(responseCode = "400", description = "Request validation failed."),
            @ApiResponse(responseCode = "401", description = "The supplied value is not a refresh token issued by this application.")
    })
    public MessageResponse logout(@Valid @RequestBody RefreshTokenRequest request) {
        authService.logout(request.getRefreshToken());
        return new MessageResponse("Logged out successfully.");
    }

}
