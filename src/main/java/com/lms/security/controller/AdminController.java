package com.lms.security.controller;

import com.lms.security.dto.ChangeRoleRequest;
import com.lms.security.dto.ChangeStatusRequest;
import com.lms.security.dto.MessageResponse;
import com.lms.security.dto.UserResponse;
import com.lms.security.service.UserManagementService;
import jakarta.validation.Valid;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.responses.ApiResponse;
import io.swagger.v3.oas.annotations.responses.ApiResponses;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PatchMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

@RestController
@RequestMapping("/api/admin/users")
@Tag(name = "Admin", description = "User administration. Every operation requires the ADMIN role.")
public class AdminController {

    private final UserManagementService userManagementService;

    public AdminController(UserManagementService userManagementService) {
        this.userManagementService = userManagementService;
    }

    @GetMapping
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "List all users", description = "ADMIN only. Returns public user profiles without credential data.")
    @SecurityRequirement(name = "bearerAuth")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "User list returned."),
            @ApiResponse(responseCode = "401", description = "Authentication is required."),
            @ApiResponse(responseCode = "403", description = "ADMIN role required.")
    })
    public List<UserResponse> getAllUsers() {
        return userManagementService.getAllUsers();
    }

    @PutMapping("/{id}/role")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Change user role", description = "ADMIN only. Assigns STUDENT, INSTRUCTOR, or ADMIN to the selected user.")
    @SecurityRequirement(name = "bearerAuth")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Role updated."),
            @ApiResponse(responseCode = "400", description = "Role is missing or invalid."),
            @ApiResponse(responseCode = "404", description = "User was not found."),
            @ApiResponse(responseCode = "403", description = "ADMIN role required.")
    })
    public UserResponse changeRole(@PathVariable Long id, @Valid @RequestBody ChangeRoleRequest request) {
        return userManagementService.changeRole(id, request.getRole());
    }

    @PutMapping("/{id}/status")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Change account status", description = "ADMIN only. Enables or disables the selected user account.")
    @SecurityRequirement(name = "bearerAuth")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Account status updated."),
            @ApiResponse(responseCode = "400", description = "Enabled status is missing."),
            @ApiResponse(responseCode = "404", description = "User was not found."),
            @ApiResponse(responseCode = "403", description = "ADMIN role required.")
    })
    public UserResponse changeStatus(@PathVariable Long id, @Valid @RequestBody ChangeStatusRequest request) {
        return userManagementService.changeStatus(id, request.getEnabled());
    }

    @PatchMapping("/{userId}/unlock")
    @PreAuthorize("hasRole('ADMIN')")
    @Operation(summary = "Unlock a user account", description = "ADMIN only. Clears the account lock and failed login counter.")
    @SecurityRequirement(name = "bearerAuth")
    @ApiResponses({
            @ApiResponse(responseCode = "200", description = "Account unlocked."),
            @ApiResponse(responseCode = "404", description = "User was not found."),
            @ApiResponse(responseCode = "403", description = "ADMIN role required.")
    })
    public MessageResponse unlockAccount(@PathVariable Long userId) {
        userManagementService.unlockAccount(userId);
        return new MessageResponse("User account unlocked successfully.");
    }
}
