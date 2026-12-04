package com.lms.security.dto;

import java.time.Instant;
import io.swagger.v3.oas.annotations.media.Schema;

@Schema(description = "Course details returned by the course API.")
public class CourseResponse {

    @Schema(description = "Database identifier.", example = "101")
    private Long id;
    @Schema(description = "Course title.", example = "Introduction to Biology")
    private String title;
    @Schema(description = "Course overview.")
    private String description;
    @Schema(description = "UTC creation timestamp.", example = "2026-12-03T12:00:00Z")
    private Instant createdAt;

    public CourseResponse() {
    }

    public CourseResponse(Long id, String title, String description, Instant createdAt) {
        this.id = id;
        this.title = title;
        this.description = description;
        this.createdAt = createdAt;
    }

    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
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

    public Instant getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(Instant createdAt) {
        this.createdAt = createdAt;
    }
}
