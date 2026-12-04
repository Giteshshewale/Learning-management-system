package com.lms.security.dto;

import com.lms.security.enums.Role;
import jakarta.validation.constraints.NotNull;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Role assignment requested by an administrator.")
public class ChangeRoleRequest {

    @Schema(description = "New role for the user.", example = "INSTRUCTOR", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotNull(message = "Role is required.")
    private Role role;

    public ChangeRoleRequest() {
    }

    public ChangeRoleRequest(Role role) {
        this.role = role;
    }

    public Role getRole() {
        return role;
    }

    public void setRole(Role role) {
        this.role = role;
    }
}
