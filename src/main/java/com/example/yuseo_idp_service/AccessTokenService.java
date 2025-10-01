package com.example.yuseo_idp_service;

import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Service
public class AccessTokenService {
    private final Map<String, String> accessTokenStore = new ConcurrentHashMap<>();
    
    public void saveAccessAndRefreshToken(String accessToken, String refreshToken){
        accessTokenStore.put(accessToken,refreshToken);
    }
    
    public String getRefreshToken(String accessToken){
        return accessTokenStore.get(accessToken);
    }
    
    public boolean isExistAccessToken(String accessToken){
        return accessTokenStore.get(accessToken) != null;
    }
    
    public void revokeAccessToken(String accessToken){
        accessTokenStore.remove(accessToken);
    }

   
}
