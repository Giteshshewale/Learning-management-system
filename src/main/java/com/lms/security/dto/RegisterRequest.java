package com.lms.security.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Information required to create a student account.")
public class RegisterRequest {

    @Schema(description = "Full name of the new user.", example = "Alex Morgan", maxLength = 120)
    @NotBlank(message = "Name is required.")
    @Size(max = 120, message = "Name must not exceed 120 characters.")
    private String name;

    @Schema(description = "Unique email address used as the login username.", example = "alex@example.com",
            maxLength = 254, format = "email")
    @NotBlank(message = "Email is required.")
    @Email(message = "Email must be a valid email address.")
    @Size(max = 254, message = "Email must not exceed 254 characters.")
    private String email;

    @Schema(description = "Password with at least eight characters, including uppercase, lowercase, digit, and special character.",
            format = "password", accessMode = Schema.AccessMode.WRITE_ONLY, minLength = 8)
    @NotBlank(message = "Password is required.")
    @Size(min = 8, message = "Password must be at least 8 characters long.")
    @Pattern(
            regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[^A-Za-z\\d\\s]).+$",
            message = "Password must include an uppercase letter, a lowercase letter, a digit, and a special character."
    )
    private String password;

    public RegisterRequest() {
    }

    public RegisterRequest(String name, String email, String password) {
        this.name = name;
        this.email = email;
        this.password = password;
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

    public String getPassword() {
        return password;
    }

    public void setPassword(String password) {
        this.password = password;
    }
}
