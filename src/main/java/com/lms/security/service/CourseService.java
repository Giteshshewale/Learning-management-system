package com.lms.security.service;

import com.lms.security.dto.CourseRequest;
import com.lms.security.dto.CourseResponse;
import com.lms.security.entity.Course;
import com.lms.security.exception.AuthException;
import com.lms.security.repository.CourseRepository;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
@Transactional(readOnly = true)
public class CourseService {

    private final CourseRepository courseRepository;

    public CourseService(CourseRepository courseRepository) {
        this.courseRepository = courseRepository;
    }

    public List<CourseResponse> getCourses() {
        return courseRepository.findAll().stream().map(this::toResponse).toList();
    }

    @Transactional
    public CourseResponse createCourse(CourseRequest request) {
        Course course = new Course(request.getTitle().trim(), request.getDescription().trim());
        return toResponse(courseRepository.save(course));
    }

    @Transactional
    public void deleteCourse(Long courseId) {
        if (!courseRepository.existsById(courseId)) {
            throw new AuthException(HttpStatus.NOT_FOUND, "Course was not found.");
        }
        courseRepository.deleteById(courseId);
    }

    private CourseResponse toResponse(Course course) {
        return new CourseResponse(course.getId(), course.getTitle(), course.getDescription(), course.getCreatedAt());
    }
}
