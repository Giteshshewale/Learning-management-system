package com.lms.security.dto;

import jakarta.validation.constraints.NotNull;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Enabled or disabled state requested by an administrator.")
public class ChangeStatusRequest {

    @Schema(description = "Whether the account should be enabled.", example = "true", requiredMode = Schema.RequiredMode.REQUIRED)
    @NotNull(message = "Enabled status is required.")
    private Boolean enabled;

    public ChangeStatusRequest() {
    }

    public ChangeStatusRequest(Boolean enabled) {
        this.enabled = enabled;
    }

    public Boolean getEnabled() {
        return enabled;
    }

    public void setEnabled(Boolean enabled) {
        this.enabled = enabled;
    }
}
