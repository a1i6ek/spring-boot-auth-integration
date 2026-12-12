package com.avtotet.api.security;

import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties("store.auth")
public record AuthProperties(String issuer, String jwksUri, String audience, String adminRole) {
}
