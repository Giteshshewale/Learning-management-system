package com.lms.security.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.lms.security.dto.CourseRequest;
import com.lms.security.dto.ChangeRoleRequest;
import com.lms.security.dto.ChangeStatusRequest;
import com.lms.security.entity.Course;
import com.lms.security.entity.User;
import com.lms.security.enums.Role;
import com.lms.security.repository.CourseRepository;
import com.lms.security.repository.RefreshTokenRepository;
import com.lms.security.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "spring.datasource.url=jdbc:h2:mem:lms-security-test;DB_CLOSE_DELAY=-1;MODE=MySQL",
        "spring.datasource.username=sa",
        "spring.datasource.password=",
        "spring.datasource.driver-class-name=org.h2.Driver",
        "spring.jpa.hibernate.ddl-auto=create-drop",
        "app.security.jwt.secret=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "app.security.jwt.expiration-ms=900000"
})
@AutoConfigureMockMvc
class RoleAuthorizationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private CourseRepository courseRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private User currentUser;

    @BeforeEach
    void cleanAndSeedUser() {
        refreshTokenRepository.deleteAll();
        courseRepository.deleteAll();
        userRepository.deleteAll();
        currentUser = userRepository.saveAndFlush(new User(
                "Learner", "learner@example.com", passwordEncoder.encode("Strong!Pass1"), Role.STUDENT));
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void adminCanListUsersAndChangeRoleAndStatus() throws Exception {
        mockMvc.perform(get("/api/admin/users"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].email").value("learner@example.com"))
                .andExpect(jsonPath("$[0].password").doesNotExist());

        mockMvc.perform(put("/api/admin/users/{id}/role", currentUser.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new ChangeRoleRequest(Role.INSTRUCTOR))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("INSTRUCTOR"));

        mockMvc.perform(put("/api/admin/users/{id}/status", currentUser.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new ChangeStatusRequest(false))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.enabled").value(false));
    }

    @Test
    @WithMockUser(roles = "STUDENT")
    void nonAdminCannotManageUsers() throws Exception {
        mockMvc.perform(get("/api/admin/users")).andExpect(status().isForbidden());
        mockMvc.perform(put("/api/admin/users/{id}/role", currentUser.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new ChangeRoleRequest(Role.ADMIN))))
                .andExpect(status().isForbidden());
        mockMvc.perform(put("/api/admin/users/{id}/status", currentUser.getId())
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new ChangeStatusRequest(false))))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void adminCanUnlockAnAccount() throws Exception {
        currentUser.setAccountLocked(true);
        currentUser.setFailedLoginAttempts(5);
        currentUser.setLockTime(Instant.now());
        userRepository.saveAndFlush(currentUser);

        mockMvc.perform(patch("/api/admin/users/{id}/unlock", currentUser.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value("User account unlocked successfully."));

        org.junit.jupiter.api.Assertions.assertFalse(
                userRepository.findById(currentUser.getId()).orElseThrow().isAccountLocked());
    }

    @Test
    @WithMockUser(username = "learner@example.com", roles = "STUDENT")
    void meUsesAuthenticatedPrincipalAndIgnoresIdentityParameters() throws Exception {
        mockMvc.perform(get("/api/me").param("email", "someone-else@example.com"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("learner@example.com"));
    }

    @Test
    @WithMockUser(roles = "STUDENT")
    void studentCanReadCourses() throws Exception {
        mockMvc.perform(get("/api/courses")).andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "INSTRUCTOR")
    void instructorCanReadCourses() throws Exception {
        mockMvc.perform(get("/api/courses")).andExpect(status().isOk());
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void adminCanReadCourses() throws Exception {
        mockMvc.perform(get("/api/courses")).andExpect(status().isOk());
    }

    @Test
    void unauthenticatedRequestReturnsStandardJson401() throws Exception {
        mockMvc.perform(get("/api/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.timestamp").exists())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"))
                .andExpect(jsonPath("$.message").exists())
                .andExpect(jsonPath("$.path").value("/api/me"));
    }

    @Test
    void malformedBearerTokenReturnsStandardJson401() throws Exception {
        mockMvc.perform(get("/api/me").header("Authorization", "Bearer not-a-jwt"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value(
                        "The bearer token is invalid or expired."));
    }

    @Test
    @WithMockUser(roles = "STUDENT")
    void forbiddenRequestReturnsStandardJson403() throws Exception {
        mockMvc.perform(get("/api/admin/users"))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.timestamp").exists())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.error").value("Forbidden"))
                .andExpect(jsonPath("$.message").exists())
                .andExpect(jsonPath("$.path").value("/api/admin/users"));
    }

    @Test
    void swaggerUiAndOpenApiDescriptionArePublicAndConfiguredForBearerJwt() throws Exception {
        mockMvc.perform(get("/swagger-ui/index.html"))
                .andExpect(status().isOk());

        mockMvc.perform(get("/api-docs"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.type").value("http"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.scheme").value("bearer"))
                .andExpect(jsonPath("$.components.securitySchemes.bearerAuth.bearerFormat").value("JWT"))
                .andExpect(jsonPath("$['paths']['/api/admin/users']['get']['security'][0]['bearerAuth']")
                        .exists())
                .andExpect(jsonPath("$['paths']['/api/auth/login']['post']['security']").doesNotExist());
    }

    @Test
    @WithMockUser(roles = "INSTRUCTOR")
    void instructorCanCreateCourse() throws Exception {
        mockMvc.perform(post("/api/courses")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CourseRequest("Intro to LMS", "Course description"))))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.id").exists())
                .andExpect(jsonPath("$.title").value("Intro to LMS"));
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void adminCanCreateCourse() throws Exception {
        mockMvc.perform(post("/api/courses")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CourseRequest("Intro to LMS", "Course description"))))
                .andExpect(status().isCreated());
    }

    @Test
    @WithMockUser(roles = "STUDENT")
    void studentCannotCreateCourse() throws Exception {
        mockMvc.perform(post("/api/courses")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(
                                new CourseRequest("Intro to LMS", "Course description"))))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "ADMIN")
    void adminCanDeleteCourse() throws Exception {
        Course course = courseRepository.saveAndFlush(new Course("Intro to LMS", "Course description"));
        mockMvc.perform(delete("/api/courses/{id}", course.getId()))
                .andExpect(status().isNoContent());
    }

    @Test
    @WithMockUser(roles = "INSTRUCTOR")
    void instructorCannotDeleteCourse() throws Exception {
        Course course = courseRepository.saveAndFlush(new Course("Intro to LMS", "Course description"));
        mockMvc.perform(delete("/api/courses/{id}", course.getId()))
                .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(roles = "INSTRUCTOR")
    void instructorCannotAccessStudentRoute() throws Exception {
        mockMvc.perform(get("/api/student/future-endpoint"))
                .andExpect(status().isForbidden());
    }
}
