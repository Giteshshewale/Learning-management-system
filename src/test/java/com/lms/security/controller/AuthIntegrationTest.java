package com.lms.security.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lms.security.dto.AuthResponse;
import com.lms.security.dto.LoginRequest;
import com.lms.security.dto.RefreshTokenRequest;
import com.lms.security.dto.RegisterRequest;
import com.lms.security.entity.User;
import com.lms.security.repository.CourseRepository;
import com.lms.security.repository.RefreshTokenRepository;
import com.lms.security.repository.UserRepository;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:lms-auth-test;DB_CLOSE_DELAY=-1;MODE=MySQL",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "app.security.jwt.secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "app.security.jwt.expiration-ms=900000",
        "app.security.jwt.refresh-expiration-ms=604800000",
        "app.security.lockout.max-failed-attempts=5",
        "app.security.lockout.duration-ms=900000"
})
@AutoConfigureMockMvc
class AuthIntegrationTest {

    private static final String TEST_JWT_SECRET = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    private static final String EMAIL = "student@example.com";
    private static final String PASSWORD = "Str0ng!Pass";

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private CourseRepository courseRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void clearDatabase() {
        refreshTokenRepository.deleteAll();
        courseRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void successfulRegistrationCreatesStudentAndDoesNotReturnPassword() throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RegisterRequest("Student One", EMAIL, PASSWORD))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.email").value(EMAIL))
                .andExpect(jsonPath("$.role").value("STUDENT"))
                .andExpect(jsonPath("$.password").doesNotExist());

        User user = userRepository.findByEmail(EMAIL).orElseThrow();
        assertTrue(passwordEncoder.matches(PASSWORD, user.getPassword()));
    }

    @Test
    void duplicateEmailRegistrationReturnsConflict() throws Exception {
        registerAccount();

        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RegisterRequest("Another Student", EMAIL, PASSWORD))))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.status").value(409))
                .andExpect(jsonPath("$.path").value("/api/auth/register"));

        assertEquals(1, userRepository.count());
    }

    @Test
    void successfulLoginReturnsAccessAndRefreshTokens() throws Exception {
        registerAccount();

        AuthResponse response = login(EMAIL, PASSWORD);
        assertNotNull(response.getAccessToken());
        assertNotNull(response.getRefreshToken());
        assertEquals("Bearer", response.getTokenType());
        assertTrue(refreshTokenRepository.existsByToken(hash(response.getRefreshToken())));
    }

    @Test
    void wrongPasswordReturnsHttp401() throws Exception {
        registerAccount();

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new LoginRequest(EMAIL, "Wrong!Pass123"))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("Invalid email or password."));
    }

    @Test
    void refreshRotatesRefreshTokenAndReturnsNewAccessToken() throws Exception {
        registerAccount();
        AuthResponse initial = login(EMAIL, PASSWORD);

        AuthResponse refreshed = refresh(initial.getRefreshToken());
        assertNotNull(refreshed.getAccessToken());
        assertNotNull(refreshed.getRefreshToken());
        assertNotEquals(initial.getRefreshToken(), refreshed.getRefreshToken());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RefreshTokenRequest(initial.getRefreshToken()))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutRevokesRefreshTokenAndRefreshRejectsIt() throws Exception {
        registerAccount();
        AuthResponse initial = login(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RefreshTokenRequest(initial.getRefreshToken()))))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RefreshTokenRequest(initial.getRefreshToken()))))
                .andExpect(status().isOk());

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RefreshTokenRequest(initial.getRefreshToken()))))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void logoutRejectsAccessTokenInsteadOfRefreshToken() throws Exception {
        registerAccount();
        AuthResponse tokens = login(EMAIL, PASSWORD);

        mockMvc.perform(post("/api/auth/logout")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RefreshTokenRequest(tokens.getAccessToken()))))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.message").value("Refresh token is invalid, expired, or revoked."));

        mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RefreshTokenRequest(tokens.getRefreshToken()))))
                .andExpect(status().isOk());
    }

    @Test
    void fiveConsecutiveFailedLoginsLockAccount() throws Exception {
        registerAccount();

        for (int attempt = 0; attempt < 5; attempt++) {
            mockMvc.perform(post("/api/auth/login")
                            .contentType(MediaType.APPLICATION_JSON)
                            .content(json(new LoginRequest(EMAIL, "Wrong!Pass123"))))
                    .andExpect(status().isUnauthorized());
        }

        User lockedUser = userRepository.findByEmail(EMAIL).orElseThrow();
        assertTrue(lockedUser.isAccountLocked());
        assertEquals(5, lockedUser.getFailedLoginAttempts());

        mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new LoginRequest(EMAIL, PASSWORD))))
                .andExpect(status().is(423))
                .andExpect(jsonPath("$.status").value(423));
    }

    @Test
    void requestWithoutTokenReturnsHttp401() throws Exception {
        mockMvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401));
    }

    @Test
    void studentOnAdminEndpointReceivesHttp403() throws Exception {
        mockMvc.perform(get("/api/admin/users").with(
                        org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors
                                .user("student@example.com").roles("STUDENT")))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403));
    }

    @Test
    void expiredJwtIsRejectedWithHttp401() throws Exception {
        Instant now = Instant.now();
        String expiredToken = Jwts.builder()
                .subject(EMAIL)
                .issuedAt(Date.from(now.minusSeconds(120)))
                .expiration(Date.from(now.minusSeconds(60)))
                .signWith(Keys.hmacShaKeyFor(Decoders.BASE64.decode(TEST_JWT_SECRET)))
                .compact();

        mockMvc.perform(get("/api/me").header("Authorization", "Bearer " + expiredToken))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("The bearer token is invalid or expired."));
    }

    private void registerAccount() throws Exception {
        mockMvc.perform(post("/api/auth/register")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RegisterRequest("Student One", EMAIL, PASSWORD))))
                .andExpect(status().isCreated());
    }

    private AuthResponse login(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new LoginRequest(email, password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), AuthResponse.class);
    }

    private AuthResponse refresh(String refreshToken) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/auth/refresh")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(json(new RefreshTokenRequest(refreshToken))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readValue(result.getResponse().getContentAsString(), AuthResponse.class);
    }

    private String json(Object value) throws Exception {
        return objectMapper.writeValueAsString(value);
    }

    private String hash(String rawToken) throws Exception {
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256")
                .digest(rawToken.getBytes(java.nio.charset.StandardCharsets.UTF_8));
        return java.util.HexFormat.of().formatHex(digest);
    }
}
