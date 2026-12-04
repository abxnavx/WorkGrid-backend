package com.workgrid.dto;

public record AuthResponse(
        String accessToken,
        String tokenType,
        long expiresIn,
        UserResponse user
) {
    public static AuthResponse bearer(String accessToken, long expiresInMillis, UserResponse user) {
        return new AuthResponse(accessToken, "Bearer", expiresInMillis / 1000, user);
    }
}
