package com.workgrid.security;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.JwtParser;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.io.DecodingException;
import io.jsonwebtoken.security.Keys;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.time.Instant;
import java.util.Date;
import java.util.Optional;

@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);
    private static final String ROLE_CLAIM = "role";
    private static final String ROLE_PREFIX = "ROLE_";

    private final SecretKey signingKey;
    private final JwtParser jwtParser;
    private final long jwtExpirationMs;

    public JwtService(
            @Value("${jwt.secret}") String jwtSecret,
            @Value("${jwt.expiration}") long jwtExpirationMs) {
        if (jwtSecret == null || jwtSecret.isBlank()) {
            throw new IllegalStateException("JWT secret must be configured.");
        }
        if (jwtExpirationMs <= 0) {
            throw new IllegalStateException("JWT expiration must be greater than zero.");
        }

        try {
            byte[] keyBytes = Decoders.BASE64.decode(jwtSecret.trim());
            this.signingKey = Keys.hmacShaKeyFor(keyBytes);
        } catch (DecodingException | IllegalArgumentException ex) {
            throw new IllegalStateException("Invalid Base64 JWT secret configuration.", ex);
        }

        this.jwtParser = Jwts.parser()
                .verifyWith(this.signingKey)
                .build();
        this.jwtExpirationMs = jwtExpirationMs;
    }

    public String generateToken(UserDetails userDetails) {
        if (userDetails == null || userDetails.getUsername() == null || userDetails.getUsername().isBlank()) {
            throw new IllegalArgumentException("Authenticated user details must contain an email.");
        }
        String role = extractRoleFromAuthorities(userDetails);
        return generateToken(userDetails.getUsername(), role);
    }

    public String generateToken(String email, String role) {
        if (email == null || email.isBlank()) {
            throw new IllegalArgumentException("Subject email must not be blank.");
        }

        Instant now = Instant.now();
        Instant expiresAt = now.plusMillis(jwtExpirationMs);

        var builder = Jwts.builder()
                .subject(email)
                .issuedAt(Date.from(now))
                .expiration(Date.from(expiresAt));

        if (role != null && !role.isBlank()) {
            builder.claim(ROLE_CLAIM, normalizeRole(role));
        }

        return builder.signWith(signingKey).compact();
    }

    public String extractUsername(String token) {
        return parseClaimsSafely(token)
                .map(Claims::getSubject)
                .orElse(null);
    }

    public String extractRole(String token) {
        return parseClaimsSafely(token)
                .map(claims -> claims.get(ROLE_CLAIM, String.class))
                .orElse(null);
    }

    public boolean isTokenValid(String token) {
        return parseClaimsSafely(token)
                .filter(this::hasValidClaims)
                .isPresent();
    }

    public boolean isTokenValid(String token, UserDetails userDetails) {
        if (userDetails == null) {
            return false;
        }
        return belongsToUser(token, userDetails.getUsername());
    }

    public boolean belongsToUser(String token, String expectedEmail) {
        if (expectedEmail == null || expectedEmail.isBlank()) {
            return false;
        }
        return parseClaimsSafely(token)
                .filter(this::hasValidClaims)
                .map(Claims::getSubject)
                .filter(expectedEmail::equals)
                .isPresent();
    }

    private Optional<Claims> parseClaimsSafely(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        try {
            Claims claims = jwtParser.parseSignedClaims(token).getPayload();
            return Optional.ofNullable(claims);
        } catch (JwtException | IllegalArgumentException ex) {
            log.debug("JWT validation failed: {}", ex.getClass().getSimpleName());
            return Optional.empty();
        }
    }

    private boolean hasValidClaims(Claims claims) {
        String subject = claims.getSubject();
        Date expiration = claims.getExpiration();
        return subject != null && !subject.isBlank()
                && expiration != null && expiration.after(new Date());
    }

    private String extractRoleFromAuthorities(UserDetails userDetails) {
        return userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .filter(authority -> authority != null && !authority.isBlank())
                .findFirst()
                .map(this::normalizeRole)
                .orElse("");
    }

    private String normalizeRole(String role) {
        String trimmed = role.trim();
        return trimmed.startsWith(ROLE_PREFIX)
                ? trimmed.substring(ROLE_PREFIX.length())
                : trimmed;
    }
}
