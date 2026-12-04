package com.workgrid.service;

import com.workgrid.dto.AuthResponse;
import com.workgrid.dto.LoginRequest;
import com.workgrid.dto.UserResponse;
import com.workgrid.entity.User;
import com.workgrid.enums.UserRole;
import com.workgrid.enums.UserStatus;
import com.workgrid.repository.UserRepository;
import com.workgrid.security.JwtService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private final AuthenticationManager authenticationManager;
    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final long jwtExpirationMs;

    public AuthService(
            AuthenticationManager authenticationManager,
            JwtService jwtService,
            UserRepository userRepository,
            @Value("${jwt.expiration}") long jwtExpirationMs) {
        this.authenticationManager = authenticationManager;
        this.jwtService = jwtService;
        this.userRepository = userRepository;
        this.jwtExpirationMs = jwtExpirationMs;
    }

    @Transactional(readOnly = true)
    public AuthResponse loginAdmin(LoginRequest request) {
        String email = request.email().trim();

        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(email, request.password())
        );

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new BadCredentialsException("Invalid email or password."));

        if (user.getStatus() != UserStatus.ACTIVE) {
            throw new DisabledException("User account is not active.");
        }

        if (user.getRole() != UserRole.ADMIN) {
            throw new AccessDeniedException("Administrator privileges are required to access this portal.");
        }

        String accessToken = (authentication.getPrincipal() instanceof UserDetails userDetails)
                ? jwtService.generateToken(userDetails)
                : jwtService.generateToken(user.getEmail(), user.getRole().name());

        return AuthResponse.bearer(accessToken, jwtExpirationMs, UserResponse.from(user));
    }
}
