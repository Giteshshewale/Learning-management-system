package com.lms.security.dto;

import com.lms.security.enums.Role;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Public user profile. Password and credential data are never included.")
public class UserResponse {

    @Schema(description = "Database identifier.", example = "42")
    private Long id;
    @Schema(description = "User's display name.", example = "Alex Morgan")
    private String name;
    @Schema(description = "User's email address.", example = "alex@example.com", format = "email")
    private String email;
    @Schema(description = "Assigned LMS role.", example = "STUDENT")
    private Role role;
    @Schema(description = "Whether the account is enabled.", example = "true")
    private boolean enabled;

    public UserResponse() {
    }

    public UserResponse(Long id, String name, String email, Role role, boolean enabled) {
        this.id = id;
        this.name = name;
        this.email = email;
        this.role = role;
        this.enabled = enabled;
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getName() {
        return name;
    }

    public void setName(String name) {
        this.name = name;
    }

    public String getEmail() {
        return email;
    }

    public void setEmail(String email) {
        this.email = email;
    }

    public Role getRole() {
        return role;
    }

    public void setRole(Role role) {
        this.role = role;
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }
}
