package com.shivam.artist_backend.auth;

import com.shivam.artist_backend.auth.dto.AuthResponse;
import com.shivam.artist_backend.auth.dto.LoginRequest;
import com.shivam.artist_backend.auth.dto.RefreshTokenRequest;
import com.shivam.artist_backend.auth.dto.SignupRequest;
import com.shivam.artist_backend.common.exception.ConflictException;
import com.shivam.artist_backend.common.exception.UnauthorizedException;
import com.shivam.artist_backend.user.User;
import com.shivam.artist_backend.user.UserRepository;
import com.shivam.artist_backend.user.dto.UserResponse;
import java.time.Instant;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class AuthService {

    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final TokenService tokenService;

    public AuthService(
            UserRepository userRepository,
            RefreshTokenRepository refreshTokenRepository,
            PasswordEncoder passwordEncoder,
            AuthenticationManager authenticationManager,
            TokenService tokenService
    ) {
        this.userRepository = userRepository;
        this.refreshTokenRepository = refreshTokenRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.tokenService = tokenService;
    }

    @Transactional
    public AuthResponse signup(SignupRequest request) {
        String email = normalize(request.email());
        String username = normalize(request.username());
        String displayName = request.displayName().trim();

        if (userRepository.existsByEmail(email)) {
            throw new ConflictException("An account with this email already exists");
        }
        if (userRepository.existsByUsername(username)) {
            throw new ConflictException("This username is already taken");
        }

        String passwordHash = passwordEncoder.encode(request.password());
        User user = new User(email, username, displayName, passwordHash);
        user = userRepository.save(user);

        log.info("New user registered: userId={}, username={}", user.getId(), user.getUsername());
        return issueTokenPair(user);
    }

    @Transactional
    public AuthResponse login(LoginRequest request) {
        String email = normalize(request.email());

        // Delegates password verification (BCrypt) and enabled check to Spring Security.
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(email, request.password())
        );

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new UnauthorizedException("Invalid email or password"));

        log.info("User logged in: userId={}", user.getId());
        return issueTokenPair(user);
    }

    @Transactional
    public AuthResponse refresh(RefreshTokenRequest request) {
        Instant now = Instant.now();
        String tokenHash = tokenService.hashRefreshToken(request.refreshToken());

        RefreshToken existing = refreshTokenRepository.findByTokenHash(tokenHash)
                .orElseThrow(() -> new UnauthorizedException("Invalid refresh token"));

        if (existing.isRevoked() || existing.isExpired(now)) {
            throw new UnauthorizedException("Refresh token has expired or been revoked");
        }

        User user = existing.getUser();
        if (!user.isEnabled()) {
            existing.revoke();
            throw new UnauthorizedException("This account is currently disabled");
        }

        // Rotate: revoke the old refresh token so it cannot be reused.
        existing.revoke();
        log.debug("Refresh token rotated for userId={}", user.getId());
        return issueTokenPair(user);
    }

    @Transactional
    public void logout(RefreshTokenRequest request) {
        String tokenHash = tokenService.hashRefreshToken(request.refreshToken());
        refreshTokenRepository.findByTokenHash(tokenHash)
                .ifPresent(token -> {
                    token.revoke();
                    log.debug("Refresh token revoked for userId={}", token.getUser().getId());
                });
    }

    private AuthResponse issueTokenPair(User user) {
        Instant now = Instant.now();
        String accessToken = tokenService.generateAccessToken(user, now);

        String rawRefreshToken = tokenService.generateRawRefreshToken();
        String refreshTokenHash = tokenService.hashRefreshToken(rawRefreshToken);
        RefreshToken refreshToken = new RefreshToken(
                user,
                refreshTokenHash,
                tokenService.refreshTokenExpiry(now)
        );
        refreshTokenRepository.save(refreshToken);

        return AuthResponse.bearer(
                accessToken,
                rawRefreshToken,
                tokenService.accessTokenTtlSeconds(),
                UserResponse.from(user)
        );
    }

    private String normalize(String value) {
        return value.trim().toLowerCase(Locale.ROOT);
    }
}
