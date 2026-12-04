package com.lms.security.service;

import com.lms.security.dto.AuthResponse;
import com.lms.security.dto.LoginRequest;
import com.lms.security.dto.RegisterRequest;
import com.lms.security.dto.UserResponse;
import com.lms.security.entity.RefreshToken;
import com.lms.security.entity.User;
import com.lms.security.enums.Role;
import com.lms.security.exception.AuthException;
import com.lms.security.repository.RefreshTokenRepository;
import com.lms.security.repository.UserRepository;
import com.lms.security.security.CustomUserDetailsService;
import com.lms.security.security.JwtService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;

@Service
public class AuthService {

    private static final int REFRESH_TOKEN_BYTES = 64;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final CustomUserDetailsService userDetailsService;
    private final long refreshTokenExpirationMs;
    private final int maxFailedAttempts;
    private final long lockoutDurationMs;

    public AuthService(UserRepository userRepository,
                       RefreshTokenRepository refreshTokenRepository,
                       PasswordEncoder passwordEncoder,
                       JwtService jwtService,
                       CustomUserDetailsService userDetailsService,
                       @Value("${app.security.jwt.refresh-expiration-ms:604800000}") long refreshTokenExpirationMs,
                       @Value("${app.security.lockout.max-failed-attempts:5}") int maxFailedAttempts,
                       @Value("${app.security.lockout.duration-ms:900000}") long lockoutDurationMs) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.userDetailsService = userDetailsService;
        if (refreshTokenExpirationMs <= 0 || maxFailedAttempts <= 0 || lockoutDurationMs <= 0) {
            throw new IllegalArgumentException("Token expiration and account lockout settings must be positive");
        }
        this.refreshTokenExpirationMs = refreshTokenExpirationMs;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockoutDurationMs = lockoutDurationMs;
    }

    @Transactional
    public UserResponse register(RegisterRequest request) {
        String email = normalizeEmail(request.getEmail());
        if (userRepository.existsByEmail(email)) {
            throw new AuthException(HttpStatus.CONFLICT, "An account with this email already exists.");
        }

        User user = new User(request.getName().trim(), email,
                passwordEncoder.encode(request.getPassword()), Role.STUDENT);
        user = userRepository.saveAndFlush(user);
        return toUserResponse(user);
    }

    @Transactional(noRollbackFor = AuthException.class)
    public AuthResponse login(LoginRequest request) {
        String email = normalizeEmail(request.getEmail());
        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "Invalid email or password."));

        if (unlockIfLockExpired(user, Instant.now())) {
            userRepository.save(user);
        }
        if (user.isAccountLocked()) {
            throw new AuthException(HttpStatus.LOCKED, "Account is temporarily locked. Try again later.");
        }
        if (!user.isEnabled()) {
            throw new AuthException(HttpStatus.FORBIDDEN, "This account is disabled.");
        }
        if (!passwordEncoder.matches(request.getPassword(), user.getPassword())) {
            int failedAttempts = user.getFailedLoginAttempts() + 1;
            user.setFailedLoginAttempts(failedAttempts);
            if (failedAttempts >= maxFailedAttempts) {
                user.setAccountLocked(true);
                user.setLockTime(Instant.now());
            }
            userRepository.save(user);
            throw new AuthException(HttpStatus.UNAUTHORIZED, "Invalid email or password.");
        }

        user.setFailedLoginAttempts(0);
        user.setAccountLocked(false);
        user.setLockTime(null);
        userRepository.save(user);
        return createAuthResponse(user, createAndStoreRefreshToken(user));
    }

    @Transactional
    public AuthResponse refresh(String rawRefreshToken) {
        String tokenHash = hashRefreshToken(rawRefreshToken);
        RefreshToken storedToken = refreshTokenRepository.findByToken(tokenHash)
                .orElseThrow(() -> invalidRefreshToken());
        Instant now = Instant.now();
        if (storedToken.isRevoked() || !storedToken.getExpiryDate().isAfter(now)) {
            throw invalidRefreshToken();
        }

        User user = storedToken.getUser();
        if (unlockIfLockExpired(user, now)) {
            userRepository.save(user);
        }
        if (!user.isEnabled() || user.isAccountLocked()) {
            throw new AuthException(HttpStatus.UNAUTHORIZED, "Refresh token is not valid for this account.");
        }

        // Rotate refresh tokens so a successfully used token cannot be reused.
        storedToken.setRevoked(true);
        refreshTokenRepository.save(storedToken);
        return createAuthResponse(user, createAndStoreRefreshToken(user));
    }

    @Transactional
    public void logout(String rawRefreshToken) {
        RefreshToken token = refreshTokenRepository.findByToken(hashRefreshToken(rawRefreshToken))
                .orElseThrow(this::invalidRefreshToken);
        token.setRevoked(true);
        refreshTokenRepository.save(token);
    }

    private AuthResponse createAuthResponse(User user, String rawRefreshToken) {
        UserDetails userDetails = userDetailsService.loadUserByUsername(user.getEmail());
        String accessToken = jwtService.generateAccessToken(userDetails);
        return new AuthResponse(accessToken, rawRefreshToken, "Bearer");
    }

    private String createAndStoreRefreshToken(User user) {
        byte[] randomBytes = new byte[REFRESH_TOKEN_BYTES];
        SECURE_RANDOM.nextBytes(randomBytes);
        String rawToken = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
        RefreshToken refreshToken = new RefreshToken(
                hashRefreshToken(rawToken), user, Instant.now().plusMillis(refreshTokenExpirationMs));
        refreshTokenRepository.save(refreshToken);
        return rawToken;
    }

    private boolean unlockIfLockExpired(User user, Instant now) {
        if (!user.isAccountLocked() || user.getLockTime() == null) {
            return false;
        }
        if (now.isBefore(user.getLockTime().plusMillis(lockoutDurationMs))) {
            return false;
        }
        user.setAccountLocked(false);
        user.setFailedLoginAttempts(0);
        user.setLockTime(null);
        return true;
    }

    private String hashRefreshToken(String rawToken) {
        if (rawToken == null || rawToken.isBlank()) {
            throw invalidRefreshToken();
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest);
        } catch (NoSuchAlgorithmException exception) {
            throw new IllegalStateException("SHA-256 is not available", exception);
        }
    }

    private AuthException invalidRefreshToken() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "Refresh token is invalid, expired, or revoked.");
    }

    private String normalizeEmail(String email) {
        return email.trim().toLowerCase(Locale.ROOT);
    }

    private UserResponse toUserResponse(User user) {
        return new UserResponse(user.getId(), user.getName(), user.getEmail(), user.getRole(), user.isEnabled());
    }
}
