package com.workgrid.config;

import com.workgrid.entity.User;
import com.workgrid.enums.UserRole;
import com.workgrid.enums.UserStatus;
import com.workgrid.repository.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.util.Optional;

@Component
@ConditionalOnProperty(
        prefix = "app.bootstrap-admin",
        name = "enabled",
        havingValue = "true",
        matchIfMissing = false
)
public class AdminBootstrapRunner implements ApplicationRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminBootstrapRunner.class);
    private static final int MIN_PASSWORD_LENGTH = 12;

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final String adminEmail;
    private final String adminPassword;

    public AdminBootstrapRunner(
            UserRepository userRepository,
            PasswordEncoder passwordEncoder,
            @Value("${app.bootstrap-admin.email:}") String adminEmail,
            @Value("${app.bootstrap-admin.password:}") String adminPassword) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.adminEmail = adminEmail;
        this.adminPassword = adminPassword;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        if (adminEmail == null || adminEmail.isBlank()) {
            throw new IllegalStateException(
                    "app.bootstrap-admin.email must be configured when admin bootstrap is enabled.");
        }
        if (adminPassword == null || adminPassword.isBlank()) {
            throw new IllegalStateException(
                    "app.bootstrap-admin.password must be configured when admin bootstrap is enabled.");
        }
        if (adminPassword.length() < MIN_PASSWORD_LENGTH) {
            throw new IllegalStateException(
                    "app.bootstrap-admin.password must be at least " + MIN_PASSWORD_LENGTH + " characters long.");
        }

        String normalizedEmail = adminEmail.trim();
        Optional<User> existingUser = userRepository.findByEmail(normalizedEmail);

        if (existingUser.isPresent()) {
            User user = existingUser.get();
            if (user.getRole() != UserRole.ADMIN) {
                throw new IllegalStateException(
                        "Configured bootstrap admin email belongs to a non-admin account. Aborting without changes.");
            }
            log.info("Bootstrap admin account already exists; skipping provisioning.");
            return;
        }

        User adminUser = User.builder()
                .firstName("System")
                .lastName("Administrator")
                .email(normalizedEmail)
                .password(passwordEncoder.encode(adminPassword))
                .profileImage(null)
                .role(UserRole.ADMIN)
                .status(UserStatus.ACTIVE)
                .emailVerifiedAt(null)
                .build();

        userRepository.save(adminUser);
        log.info("Initial bootstrap admin account provisioned.");
    }
}
