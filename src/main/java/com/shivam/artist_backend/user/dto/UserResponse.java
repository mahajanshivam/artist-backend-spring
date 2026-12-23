package com.shivam.artist_backend.user.dto;

import com.shivam.artist_backend.user.User;
import java.time.Instant;
import java.util.UUID;

/**
 * Public-facing user representation. Never expose JPA entities (or password hashes!) over HTTP.
 */
public record UserResponse(
        UUID id,
        String email,
        String username,
        String displayName,
        Instant createdAt
) {
    public static UserResponse from(User user) {
        return new UserResponse(
                user.getId(),
                user.getEmail(),
                user.getUsername(),
                user.getDisplayName(),
                user.getCreatedAt()
        );
    }
}
