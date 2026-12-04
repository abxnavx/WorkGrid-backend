package com.workgrid.service;

import com.workgrid.dto.CreateUserRequest;
import com.workgrid.dto.UpdateUserRequest;
import com.workgrid.dto.UpdateUserStatusRequest;
import com.workgrid.dto.UserResponse;
import com.workgrid.entity.User;
import com.workgrid.enums.UserRole;
import com.workgrid.enums.UserStatus;
import com.workgrid.exception.BusinessRuleException;
import com.workgrid.exception.DuplicateResourceException;
import com.workgrid.repository.UserRepository;
import jakarta.persistence.EntityNotFoundException;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.sql.SQLException;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

@Service
public class UserService {

    private static final int MYSQL_DUPLICATE_ENTRY_ERROR_CODE = 1062;
    private static final String EMAIL_UNIQUE_CONSTRAINT_NAME = "uk6dotkott2kjsp8vw4d0m25fb7";
    private static final Set<UserStatus> ALLOWED_ADMIN_STATUSES =
            EnumSet.of(UserStatus.ACTIVE, UserStatus.INACTIVE, UserStatus.SUSPENDED);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public UserService(UserRepository userRepository, PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @Transactional
    public UserResponse createUser(CreateUserRequest request) {
        String normalizedEmail = request.email().trim().toLowerCase(Locale.ROOT);

        if (userRepository.existsByEmailIgnoreCase(normalizedEmail)) {
            throw new DuplicateResourceException("An account with this email already exists.");
        }

        User user = User.builder()
                .firstName(request.firstName().trim())
                .lastName(request.lastName().trim())
                .email(normalizedEmail)
                .password(passwordEncoder.encode(request.password()))
                .phone(normalizeOptional(request.phone()))
                .profileImage(normalizeOptional(request.profileImage()))
                .role(UserRole.USER)
                .status(UserStatus.ACTIVE)
                .build();

        try {
            User savedUser = userRepository.saveAndFlush(user);
            return UserResponse.from(savedUser);
        } catch (DataIntegrityViolationException ex) {
            if (isDuplicateEmailViolation(ex)) {
                throw new DuplicateResourceException("An account with this email already exists.");
            }
            throw ex;
        }
    }

    @Transactional(readOnly = true)
    public Page<UserResponse> getAllUsers(Pageable pageable) {
        return userRepository.findAll(pageable).map(UserResponse::from);
    }

    @Transactional(readOnly = true)
    public UserResponse getUserById(Long id) {
        return UserResponse.from(findUserOrThrow(id));
    }

    @Transactional
    public UserResponse updateUser(Long id, UpdateUserRequest request) {
        User user = findUserOrThrow(id);
        user.setFirstName(request.firstName().trim());
        user.setLastName(request.lastName().trim());
        user.setPhone(normalizeOptional(request.phone()));
        user.setProfileImage(normalizeOptional(request.profileImage()));

        User updatedUser = userRepository.saveAndFlush(user);
        return UserResponse.from(updatedUser);
    }

    @Transactional
    public UserResponse updateUserStatus(Long id, UpdateUserStatusRequest request, String currentAdminEmail) {
        return applyStatusChange(id, request.status(), currentAdminEmail);
    }

    @Transactional
    public UserResponse deactivateUser(Long id, String currentAdminEmail) {
        return applyStatusChange(id, UserStatus.INACTIVE, currentAdminEmail);
    }

    private UserResponse applyStatusChange(Long id, UserStatus targetStatus, String currentAdminEmail) {
        if (currentAdminEmail == null || currentAdminEmail.isBlank()) {
            throw new AccessDeniedException("Authenticated administrator identity is required.");
        }

        if (!ALLOWED_ADMIN_STATUSES.contains(targetStatus)) {
            throw new BusinessRuleException(
                    "Status must be one of ACTIVE, INACTIVE, or SUSPENDED.");
        }

        User targetUser = findUserOrThrow(id);

        if (targetStatus != UserStatus.ACTIVE) {
            if (targetUser.getEmail().equalsIgnoreCase(currentAdminEmail.trim())) {
                throw new BusinessRuleException("Administrators cannot deactivate their own account.");
            }

            if (targetUser.getRole() == UserRole.ADMIN && targetUser.getStatus() == UserStatus.ACTIVE) {
                List<User> lockedActiveAdmins = userRepository.findByRoleAndStatusForUpdate(
                        UserRole.ADMIN,
                        UserStatus.ACTIVE);
                boolean hasOtherActiveAdmin = lockedActiveAdmins.stream()
                        .anyMatch(admin -> !admin.getId().equals(targetUser.getId()));
                if (!hasOtherActiveAdmin) {
                    throw new BusinessRuleException("Cannot deactivate the last active administrator.");
                }
            }
        }

        targetUser.setStatus(targetStatus);
        User updatedUser = userRepository.saveAndFlush(targetUser);
        return UserResponse.from(updatedUser);
    }

    private User findUserOrThrow(Long id) {
        return userRepository.findById(id)
                .orElseThrow(() -> new EntityNotFoundException("User not found."));
    }

    private String normalizeOptional(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return value.trim();
    }

    private boolean isDuplicateEmailViolation(DataIntegrityViolationException ex) {
        Throwable cause = ex;
        while (cause != null) {
            if (cause instanceof ConstraintViolationException cve
                    && cve.getKind() == ConstraintViolationException.ConstraintKind.UNIQUE
                    && matchesEmailUniqueConstraint(cve.getConstraintName())) {
                return true;
            }
            if (cause instanceof SQLException sqlEx
                    && sqlEx.getErrorCode() == MYSQL_DUPLICATE_ENTRY_ERROR_CODE
                    && matchesEmailUniqueConstraint(sqlEx.getMessage())) {
                return true;
            }
            cause = cause.getCause();
        }
        return false;
    }

    private boolean matchesEmailUniqueConstraint(String constraintOrMessage) {
        if (constraintOrMessage == null || constraintOrMessage.isBlank()) {
            return false;
        }
        return constraintOrMessage.toLowerCase(Locale.ROOT)
                .contains(EMAIL_UNIQUE_CONSTRAINT_NAME);
    }
}
