# LMS Security Module

Standalone REST backend for LMS identity, authentication, account administration, and sample course access. The module uses Spring Security with JWT access tokens, BCrypt password hashing, persisted refresh-token revocation, account lockout, role-based authorization, and JSON error responses.

## Technology stack

- Java 17 and Spring Boot 3.5
- Maven, Spring Security 6, Spring Data JPA, and MySQL
- JWT access tokens (JJWT) and BCrypt password hashing
- Jakarta Bean Validation
- Lombok and Springdoc OpenAPI / Swagger UI
- JUnit 5, Mockito, Spring Boot Test, and H2 for tests

## Prerequisites

- JDK 17 or newer
- Maven 3.6.3 or newer
- MySQL server available locally or remotely
- Postman (optional, for the included collection)

## MySQL database setup

Run these statements in MySQL as a database administrator. Replace the example account and password with values suitable for your local environment; do not commit database credentials.

```sql
CREATE DATABASE lms_security CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'lms_app'@'localhost' IDENTIFIED BY 'replace-with-a-local-password';
GRANT SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX
    ON lms_security.* TO 'lms_app'@'localhost';
```

Hibernate is configured with `spring.jpa.hibernate.ddl-auto=update` for this starter project. For a production deployment, replace automatic schema updates with a migration tool and reviewed database migrations.

## Application configuration

Database credentials and the JWT key are supplied through environment variables. `JWT_SECRET` must be Base64 encoded and decode to at least 32 bytes. The access token lifetime defaults to 15 minutes and refresh tokens default to 7 days.

Example setup in PowerShell (the password is prompted rather than stored in the README):

```powershell
$env:DB_URL = 'jdbc:mysql://localhost:3306/lms_security?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC'
$env:DB_USERNAME = 'lms_app'
$env:DB_PASSWORD = Read-Host 'MySQL password'
$keyBytes = New-Object byte[] 32
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
$rng.GetBytes($keyBytes)
$env:JWT_SECRET = [Convert]::ToBase64String($keyBytes)
$rng.Dispose()
```

| Variable | Purpose | Default |
| --- | --- | --- |
| `DB_URL` | MySQL JDBC URL | Local `lms_security` database |
| `DB_USERNAME` | MySQL user | `root` |
| `DB_PASSWORD` | MySQL password | Empty; configure for your server |
| `JWT_SECRET` | Base64 key (minimum 32 decoded bytes) | Empty; required for token use |
| `JWT_EXPIRATION_MS` | Access token lifetime | `900000` (15 minutes) |
| `JWT_REFRESH_EXPIRATION_MS` | Refresh token lifetime | `604800000` (7 days) |
| `AUTH_MAX_FAILED_ATTEMPTS` | Attempts before lock | `5` |
| `AUTH_LOCKOUT_DURATION_MS` | Automatic lock duration | `900000` (15 minutes) |

The application listens on port `8080`. Set `DB_URL`, `DB_USERNAME`, `DB_PASSWORD`, and `JWT_SECRET` before running it. No production database password or JWT key is stored in this repository.

## Run the project

From the project root:

```bash
mvn spring-boot:run
```

Run the automated test suite:

```bash
mvn test
```

Build the application package:

```bash
mvn package
```

The test suite uses an H2 in-memory database and does not require a running MySQL server.

## Swagger / OpenAPI

- Swagger UI: <http://localhost:8080/swagger-ui/index.html>
- OpenAPI JSON: <http://localhost:8080/api-docs>
- Springdoc's redirect URL: <http://localhost:8080/swagger-ui.html>

Swagger UI and OpenAPI JSON are explicitly permitted in the Spring Security filter chain. Protected operations advertise the `bearerAuth` HTTP Bearer scheme; use the **Authorize** button and paste the access token (without adding another `Bearer ` prefix). Registration, login, refresh, and logout remain public.

## JWT authentication flow

1. Register with `POST /api/auth/register`; newly registered accounts receive the `STUDENT` role.
2. Log in with `POST /api/auth/login`. The response contains a 15-minute JWT access token and a longer-lived opaque refresh token.
3. Send protected requests with `Authorization: Bearer <accessToken>`.
4. When the access token expires, send the refresh token to `POST /api/auth/refresh`. The server validates it, revokes it, and returns a new access/refresh pair. A rotated refresh token cannot be reused.
5. Send the current refresh token to `POST /api/auth/logout` to revoke it. Access JWTs are stateless and remain valid until their expiry (up to 15 minutes) because this module does not maintain an access-token denylist.

Refresh tokens are cryptographically random opaque values. Only SHA-256 hashes are persisted. User passwords are BCrypt encoded before persistence, and response DTOs do not include password fields. User roles and enabled status are loaded from the database during JWT authentication.

## Account locking

Five consecutive failed password attempts lock the account. A successful login resets the failed-attempt counter. Locks expire automatically after `AUTH_LOCKOUT_DURATION_MS`; an administrator can also unlock a user with `PATCH /api/admin/users/{userId}/unlock`. Disabled accounts cannot log in or refresh tokens.

## API endpoint documentation

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/auth/register` | Register a student account |
| `POST` | `/api/auth/login` | Authenticate and receive access/refresh tokens |
| `POST` | `/api/auth/refresh` | Rotate refresh token and issue a new access token |
| `POST` | `/api/auth/logout` | Revoke a refresh token |
| `GET` | `/api/me` | Read the authenticated user's profile |
| `GET` | `/api/admin/users` | List users (admin only) |
| `PUT` | `/api/admin/users/{id}/role` | Change user role (admin only) |
| `PUT` | `/api/admin/users/{id}/status` | Enable/disable account (admin only) |
| `PATCH` | `/api/admin/users/{userId}/unlock` | Unlock account (admin only) |
| `GET` | `/api/courses` | List courses |
| `POST` | `/api/courses` | Create course |
| `DELETE` | `/api/courses/{id}` | Delete course (admin only) |

Request DTOs use Jakarta Bean Validation. Registration requires a name, valid email, and an eight-character minimum password with uppercase, lowercase, digit, and special character. Login requires a valid email (up to 254 characters) and nonblank password. Refresh tokens are required and limited to 512 characters. Course fields and admin role/status changes are validated as well.

## Role-based access control

URL matchers and method-level `@PreAuthorize` rules both protect the applicable controllers.

| Route | STUDENT | INSTRUCTOR | ADMIN |
| --- | :---: | :---: | :---: |
| `POST /api/auth/register`, `/login`, `/refresh`, `/logout` | Public | Public | Public |
| `GET /api/me` | Yes | Yes | Yes |
| `GET /api/courses` | Yes | Yes | Yes |
| `POST /api/courses` | No | Yes | Yes |
| `DELETE /api/courses/{id}` | No | No | Yes |
| `/api/admin/**` | No | No | Yes |
| `/api/instructor/**` | No | Yes | Yes |
| `/api/student/**` | Yes | No | Yes |
| Swagger UI and OpenAPI JSON | Public | Public | Public |

## Postman collection

Import `postman/LMS-Security-Module.postman_collection.json` and `postman/LMS-Security-Local.postman_environment.json`. Select the local environment, set `testPassword` to a strong value meeting registration validation, then run the collection in order. The registration request creates a unique test email automatically; login and refresh save the access and refresh token values to the environment. The restricted admin request uses the student token and asserts HTTP 403.

## Initial administrator setup

Public registration intentionally creates only student accounts, and there is no first-admin bootstrap endpoint. For a local submission/demo, register the intended administrator account and promote it once using an authorized database administrator, for example:

```sql
UPDATE users SET role = 'ADMIN' WHERE email = 'your-admin@example.com';
```

Treat that promotion as a controlled setup operation. Do not expose this SQL as an application endpoint.

## Package layout

Application code uses the base package `com.lms.security`, organized under `config`, `controller`, `service`, `repository`, `entity`, `dto`, `enums`, `security`, `exception`, and `util`.
