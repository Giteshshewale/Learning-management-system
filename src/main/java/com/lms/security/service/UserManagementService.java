package com.lms.security.service;

import com.lms.security.dto.UserResponse;
import com.lms.security.entity.User;
import com.lms.security.enums.Role;
import com.lms.security.exception.AuthException;
import com.lms.security.repository.UserRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@Transactional(readOnly = true)
public class UserManagementService {

    private final UserRepository userRepository;

    public UserManagementService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    public List<UserResponse> getAllUsers() {
        return userRepository.findAll().stream().map(this::toResponse).toList();
    }

    public UserResponse getCurrentUser(String authenticatedEmail) {
        return userRepository.findByEmail(authenticatedEmail)
                .map(this::toResponse)
                .orElseThrow(() -> new AuthException(HttpStatus.NOT_FOUND, "Authenticated user account was not found."));
    }

    @Transactional
    public UserResponse changeRole(Long userId, Role role) {
        User user = findUser(userId);
        user.setRole(role);
        return toResponse(userRepository.save(user));
    }

    @Transactional
    public UserResponse changeStatus(Long userId, boolean enabled) {
        User user = findUser(userId);
        user.setEnabled(enabled);
        return toResponse(userRepository.save(user));
    }

    @Transactional
    public void unlockAccount(Long userId) {
        User user = findUser(userId);
        user.setAccountLocked(false);
        user.setFailedLoginAttempts(0);
        user.setLockTime(null);
        userRepository.save(user);
    }

    private User findUser(Long userId) {
        return userRepository.findById(userId)
                .orElseThrow(() -> new AuthException(HttpStatus.NOT_FOUND, "User account was not found."));
    }

    private UserResponse toResponse(User user) {
        return new UserResponse(user.getId(), user.getName(), user.getEmail(), user.getRole(), user.isEnabled());
    }
}
