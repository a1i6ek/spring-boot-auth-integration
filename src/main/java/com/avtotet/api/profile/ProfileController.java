package com.avtotet.api.profile;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import com.avtotet.api.orders.Order.ShippingAddress;
import com.avtotet.api.security.Authorize;
import com.avtotet.api.web.ApiException;

/**
 * What the store keeps about a customer. Who they are (name, email, phone) is the identity
 * server's: the web app reads it from the ID token and userinfo, never from here.
 */
@RestController
@RequestMapping("/api/profile")
public class ProfileController {

	public record StoreProfile(ShippingAddress shippingAddress, boolean newsletter) {
	}

	private final Map<String, StoreProfile> profiles = new ConcurrentHashMap<>();

	@GetMapping
	@Authorize.Read
	public StoreProfile get(@AuthenticationPrincipal Jwt jwt) {
		return profiles.getOrDefault(jwt.getSubject(), new StoreProfile(null, false));
	}

	@PutMapping
	@Authorize.Write
	public StoreProfile put(@AuthenticationPrincipal Jwt jwt, @RequestBody StoreProfile profile) {
		ShippingAddress a = profile.shippingAddress();
		if (a != null && (blank(a.fullName()) || blank(a.line1()) || blank(a.city()) || blank(a.country()))) {
			throw ApiException.badRequest("full name, address, city and country are required");
		}
		// Kept in memory per customer: bounded, so no one can fill the server's heap.
		if (a != null && (tooLong(a.fullName(), 100) || tooLong(a.line1(), 200) || tooLong(a.city(), 100)
			|| tooLong(a.postalCode(), 20) || tooLong(a.country(), 60) || tooLong(a.phone(), 30))) {
			throw ApiException.badRequest("an address field is too long");
		}
		profiles.put(jwt.getSubject(), profile);
		return profile;
	}

	public ShippingAddress shippingAddressOf(Jwt jwt) {
		StoreProfile p = profiles.get(jwt.getSubject());
		return p == null ? null : p.shippingAddress();
	}

	private static boolean tooLong(String s, int max) {
		return s != null && s.length() > max;
	}

	private static boolean blank(String s) {
		return s == null || s.isBlank();
	}
}
