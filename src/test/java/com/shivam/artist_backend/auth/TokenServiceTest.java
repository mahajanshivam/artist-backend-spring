package com.shivam.artist_backend.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.jwk.source.ImmutableSecret;
import com.shivam.artist_backend.security.JwtProperties;
import com.shivam.artist_backend.user.User;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

class TokenServiceTest {

    private TokenService tokenService;
    private JwtDecoder jwtDecoder;

    @BeforeEach
    void setUp() {
        String secret = Base64.getEncoder().encodeToString("0123456789abcdef0123456789abcdef".getBytes());
        JwtProperties properties = new JwtProperties(
                "artist-backend-test",
                secret,
                Duration.ofMinutes(15),
                Duration.ofDays(30)
        );
        SecretKey key = new SecretKeySpec(properties.decodedSecretBytes(), "HmacSHA256");
        JwtEncoder encoder = new NimbusJwtEncoder(new ImmutableSecret<>(key));
        jwtDecoder = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        tokenService = new TokenService(encoder, properties);
    }

    @Test
    void generateAccessTokenContainsExpectedClaims() {
        User user = new User("artist@example.com", "artist1", "Artist One", "hashed");
        Instant now = Instant.now();

        String token = tokenService.generateAccessToken(user, now);
        Jwt decoded = jwtDecoder.decode(token);

        assertThat(decoded.getSubject()).isEqualTo(user.getId().toString());
        assertThat(decoded.getClaimAsString("iss")).isEqualTo("artist-backend-test");
        assertThat(decoded.getClaimAsString("email")).isEqualTo("artist@example.com");
        assertThat(decoded.getClaimAsString("username")).isEqualTo("artist1");
        assertThat(decoded.getClaimAsStringList("roles")).containsExactly("USER");
        assertThat(decoded.getExpiresAt()).isAfter(now);
    }

    @Test
    void refreshTokensAreUniqueAndDeterministicallyHashed() {
        String raw1 = tokenService.generateRawRefreshToken();
        String raw2 = tokenService.generateRawRefreshToken();

        assertThat(raw1).isNotBlank().isNotEqualTo(raw2);
        String hash1a = tokenService.hashRefreshToken(raw1);
        String hash1b = tokenService.hashRefreshToken(raw1);

        assertThat(hash1a).hasSize(64).isEqualTo(hash1b);
        assertThat(hash1a).isNotEqualTo(tokenService.hashRefreshToken(raw2));
    }
}
