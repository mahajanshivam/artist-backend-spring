package com.shivam.artist_backend.auth.dto;

import com.shivam.artist_backend.user.dto.UserResponse;

/**
 * Standard token response returned by signup, login, and refresh endpoints.
 * Clean camelCase JSON designed for Retrofit + Kotlinx Serialization.
 */
public record AuthResponse(
        String accessToken,
        String refreshToken,
        String tokenType,
        long expiresIn,
        UserResponse user
) {
    public static final String BEARER = "Bearer";

    public static AuthResponse bearer(
            String accessToken,
            String refreshToken,
            long expiresIn,
            UserResponse user
    ) {
        return new AuthResponse(accessToken, refreshToken, BEARER, expiresIn, user);
    }
}
