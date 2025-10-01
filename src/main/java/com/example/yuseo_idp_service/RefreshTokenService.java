package com.example.yuseo_idp_service;

import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.Map;
import java.util.UUID;

@Service
public class RefreshTokenService {

    private final Map<String, RefreshTokenData> refreshTokenStore = new ConcurrentHashMap<>();
    private static final long REFRESH_TOKEN_VALIDITY = 7 * 24 * 60 * 60 * 1000; // 7 days

    public String createRefreshToken(String username) {
        String token = UUID.randomUUID().toString();
        RefreshTokenData data = new RefreshTokenData(
                username,
                Instant.now().plusMillis(REFRESH_TOKEN_VALIDITY)
        );
        refreshTokenStore.put(token, data);

        // Clean up expired tokens
        cleanupExpiredTokens();

        return token;
    }

    public String validateRefreshToken(String token) {
        RefreshTokenData data = refreshTokenStore.get(token);

        if (data == null) {
            throw new RuntimeException("Refresh token not found");
        }

        if (data.expiryDate().isBefore(Instant.now())) {
            refreshTokenStore.remove(token);
            throw new RuntimeException("Refresh token expired");
        }

        return data.username();
    }

    public void revokeRefreshToken(String token) {
        refreshTokenStore.remove(token);
    }

    private void cleanupExpiredTokens() {
        refreshTokenStore.entrySet().removeIf(entry ->
                entry.getValue().expiryDate().isBefore(Instant.now())
        );
    }

    public record RefreshTokenData(String username, Instant expiryDate) {}
}
