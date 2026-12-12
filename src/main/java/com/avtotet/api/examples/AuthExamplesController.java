package com.avtotet.api.examples;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import com.avtotet.api.identity.AdminApiClient;
import com.avtotet.api.identity.IdentityServerClient;
import com.avtotet.api.security.AuthUtils;
import com.avtotet.api.security.Authorize;
import com.avtotet.api.security.Caller;

/**
 * Routes to play with the identity server: each shows one way to read or check a caller. Open
 * them with the store's Playground page, or with curl and a token:
 *
 * <p>On only where {@code store.examples.enabled} is true: in development, never in production.
 *
 * <pre>curl -H "Authorization: Bearer $TOKEN" http://localhost:8081/api/examples/me</pre>
 */
@RestController
@RequestMapping("/api/examples")
@ConditionalOnBooleanProperty("store.examples.enabled")
public class AuthExamplesController {

	private final IdentityServerClient identity;
	private final AdminApiClient adminApi;

	public AuthExamplesController(IdentityServerClient identity, AdminApiClient adminApi) {
		this.identity = identity;
		this.adminApi = adminApi;
	}

	/**
	 * The caller's own record, read through the Admin API as admin-cli. Only their own: the token
	 * is admin-cli's, so this route decides whose record may be read, and it is the caller's.
	 */
	@GetMapping("/admin-api/me")
	public Map<String, Object> adminApiMe(Caller caller) {
		return adminApi.user(caller.subject());
	}

	/**
	 * The caller's roles twice: as their token says (when it was issued) and as the identity
	 * server says now. They differ when a role was given or taken away since.
	 */
	@GetMapping("/roles")
	public Map<String, Object> roles(Caller caller) {
		var answer = new LinkedHashMap<String, Object>();
		answer.put("inToken", Map.of("roles", new java.util.TreeSet<>(caller.roles()),
			"globalRoles", new java.util.TreeSet<>(caller.globalRoles()), "issuedAt", String.valueOf(caller.issuedAt())));
		if (adminApi.enabled()) {
			AdminApiClient.CurrentRoles now = adminApi.currentRoles(caller.subject(), caller.clientId());
			answer.put("now", Map.of("roles", new java.util.TreeSet<>(now.roles()),
				"globalRoles", new java.util.TreeSet<>(now.globalRoles())));
			answer.put("changedSinceToken", !now.roles().equals(caller.roles()) || !now.globalRoles().equals(caller.globalRoles()));
		}
		else {
			answer.put("now", "the Admin API is off: set ADMIN_CLI_KEY_FILE to compare");
		}
		return answer;
	}

	/** One of the store application's roles, from the token: @Authorize.Role("support"). */
	@GetMapping("/support")
	@Authorize.Role("support")
	public Map<String, Object> support(Caller caller) {
		return Map.of("allowed", true, "because", "the token has the store's support role");
	}

	/** A global role, from the token: @Authorize.GlobalRole("staff"). */
	@GetMapping("/staff")
	@Authorize.GlobalRole("staff")
	public Map<String, Object> staff(Caller caller) {
		return Map.of("allowed", true, "because", "the token has the global staff role");
	}

	/** The admin role, in the token and still held now: for what must stop the moment it is taken away. */
	@GetMapping("/admin-now")
	@PreAuthorize("@roleCheck.holdsNow(authentication, @access.adminRole())")
	public Map<String, Object> adminNow(Caller caller) {
		return Map.of("allowed", true, "because", "the admin role is in the token and the identity server says it is still held");
	}

	/** People found through the Admin API: only for the store's admin role. */
	@GetMapping("/admin-api/users")
	@PreAuthorize("@access.isAdmin(authentication)")
	public Map<String, Object> adminApiUsers(@RequestParam(defaultValue = "") String search,
		@RequestParam(defaultValue = "10") int limit) {
		return adminApi.users(search, limit);
	}

	/** Open to everyone; says who is calling when a token came along. */
	@GetMapping("/public")
	public Map<String, Object> open(Optional<Caller> caller) {
		return Map.of(
			"signedIn", caller.isPresent(),
			"subject", caller.map(Caller::subject).orElse("anonymous"));
	}

	/** Any valid token: who the caller is, as the token says. */
	@GetMapping("/me")
	public Caller.Summary me(Caller caller) {
		return caller.summary();
	}

	/** A fixed rule, as an annotation: the store.read scope. */
	@GetMapping("/read")
	@Authorize.Read
	public Map<String, Object> read(Caller caller) {
		return Map.of("allowed", true, "because", "the token has store.read", "subject", caller.subject());
	}

	/** The same kind of rule, decided in code: the store.write scope, else 403. */
	@GetMapping("/write")
	public Map<String, Object> write() {
		Caller caller = AuthUtils.requireScopes("store.write");
		return Map.of("allowed", true, "because", "the token has store.write", "subject", caller.subject());
	}

	/** A role from the token's roles claim (Roles in the admin panel, "assert roles" on). */
	@GetMapping("/admin")
	@PreAuthorize("@access.isAdmin(authentication)")
	public Map<String, Object> admin(Caller caller) {
		return Map.of("allowed", true, "because", "the token has the admin role", "roles", caller.roles());
	}

	/** Asks rather than refuses: whether the token has a scope and a role, never 403. */
	@GetMapping("/check")
	public Map<String, Object> check(Caller caller, @RequestParam(defaultValue = "store.read") String scope,
		@RequestParam(defaultValue = "store-admin") String role) {
		var answer = new LinkedHashMap<String, Object>();
		answer.put("scope", scope);
		answer.put("hasScope", caller.hasScope(scope));
		answer.put("role", role);
		answer.put("hasRole", caller.hasRole(role));
		answer.put("secondsLeft", caller.secondsLeft());
		return answer;
	}

	/** The person's current profile, fetched from the identity server with their own token. */
	@GetMapping("/userinfo")
	public Map<String, Object> userinfo(Caller caller) {
		return identity.userinfo(caller.token());
	}

	/** Whether the identity server still considers this token live (revoked a moment ago?). */
	@GetMapping("/introspect")
	public Map<String, Object> introspect(Caller caller) {
		return identity.introspect(caller.token());
	}

	/** What the identity server publishes about itself; open to everyone. */
	@GetMapping("/discovery")
	public Map<String, Object> discovery() {
		Map<String, Object> document = identity.discovery();
		var shown = new LinkedHashMap<String, Object>();
		for (String name : List.of("issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint",
			"introspection_endpoint", "revocation_endpoint", "end_session_endpoint", "jwks_uri", "scopes_supported",
			"code_challenge_methods_supported", "id_token_signing_alg_values_supported")) {
			if (document.containsKey(name)) shown.put(name, document.get(name));
		}
		return shown;
	}

	/** The keys tokens are checked against: their ids and algorithms; open to everyone. */
	@GetMapping("/keys")
	public List<Map<String, Object>> keys() {
		Object keys = identity.keys().get("keys");
		if (!(keys instanceof List<?> list)) return List.of();
		return list.stream()
			.filter(Map.class::isInstance)
			.map(key -> (Map<?, ?>) key)
			.map(key -> {
				var shown = new LinkedHashMap<String, Object>();
				for (String name : List.of("kid", "kty", "alg", "use")) {
					if (key.get(name) != null) shown.put(name, key.get(name));
				}
				return (Map<String, Object>) shown;
			})
			.toList();
	}
}
