package com.lms.security.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lms.security.dto.ApiErrorResponse;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.time.Instant;

@Component
public class JsonAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ObjectMapper objectMapper;

    public JsonAuthenticationEntryPoint(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public void commence(HttpServletRequest request, HttpServletResponse response,
                         AuthenticationException authException) throws IOException, ServletException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        String message = authException instanceof BadCredentialsException
                ? "The bearer token is invalid or expired."
                : "Authentication is required to access this resource.";
        ApiErrorResponse body = new ApiErrorResponse(
                Instant.now(), HttpServletResponse.SC_UNAUTHORIZED, "Unauthorized",
                message, request.getRequestURI());
        objectMapper.writeValue(response.getOutputStream(), body);
    }
}
