package com.avtotet.api.likes;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.avtotet.api.catalog.Product;
import com.avtotet.api.catalog.ProductService;
import com.avtotet.api.security.Authorize;

/** Likes are keyed on `sub`, never on an address or username (docs/clients.md). */
@RestController
@RequestMapping("/api/likes")
public class LikeController {

	private final Map<String, Set<String>> likes = new ConcurrentHashMap<>();
	private final ProductService products;

	public LikeController(ProductService products) {
		this.products = products;
	}

	@GetMapping
	@Authorize.Read
	public List<Product> list(@AuthenticationPrincipal Jwt jwt) {
		return mine(jwt).stream().sorted().flatMap(id -> products.find(id).stream()).toList();
	}

	@PutMapping("/{productId}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	@Authorize.Write
	public void like(@AuthenticationPrincipal Jwt jwt, @PathVariable String productId) {
		products.get(productId);
		mine(jwt).add(productId);
	}

	@DeleteMapping("/{productId}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	@Authorize.Write
	public void unlike(@AuthenticationPrincipal Jwt jwt, @PathVariable String productId) {
		mine(jwt).remove(productId);
	}

	private Set<String> mine(Jwt jwt) {
		return likes.computeIfAbsent(jwt.getSubject(), k -> ConcurrentHashMap.newKeySet());
	}
}
