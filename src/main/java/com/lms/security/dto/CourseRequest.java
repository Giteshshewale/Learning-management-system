package com.lms.security.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Course data supplied when an instructor or administrator creates a course.")
public class CourseRequest {

    @Schema(description = "Course title.", example = "Introduction to Biology", maxLength = 150)
    @NotBlank(message = "Course title is required.")
    @Size(max = 150, message = "Course title must not exceed 150 characters.")
    private String title;

    @Schema(description = "Course overview.", maxLength = 4000)
    @NotBlank(message = "Course description is required.")
    @Size(max = 4000, message = "Course description must not exceed 4000 characters.")
    private String description;

    public CourseRequest() {
    }

    public CourseRequest(String title, String description) {
        this.title = title;
        this.description = description;
    }

    public String getTitle() {
        return title;
    }

    public void setTitle(String title) {
        this.title = title;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }
}
