package com.avtotet.api.security;

import java.util.Map;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/** What this API sees in the caller's token: handy when testing the identity server. */
@RestController
public class TokenController {

	@GetMapping("/api/me/token")
	public Map<String, Object> token(@AuthenticationPrincipal Jwt jwt) {
		return Map.of("headers", jwt.getHeaders(), "claims", jwt.getClaims());
	}
}
