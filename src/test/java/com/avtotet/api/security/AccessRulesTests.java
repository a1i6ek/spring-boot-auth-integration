package com.avtotet.api.security;

import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.jwt;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.http.MediaType;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.JwtRequestPostProcessor;
import org.springframework.test.web.servlet.MockMvc;
import org.hamcrest.Matchers;

/** Who may call what: anonymous, by scope, by the admin role, and only one's own orders. */
@SpringBootTest
@AutoConfigureMockMvc
class AccessRulesTests {

	private static final String PRODUCT = """
		{"name":"Test kettle","description":"Boils","category":"Kitchen","price":10.00,"emoji":"🫖","stock":3}
		""";

	@Autowired
	MockMvc mvc;

	private static JwtRequestPostProcessor user(String sub, String... authorities) {
		return jwt().jwt(token -> token.subject(sub).claim("client_id", "store-web"))
			.authorities(List.of(authorities).stream().<GrantedAuthority>map(SimpleGrantedAuthority::new).toList());
	}

	@Test
	void theCatalogueIsOpenToEveryone() throws Exception {
		mvc.perform(get("/api/products")).andExpect(status().isOk());
		mvc.perform(get("/api/categories")).andExpect(status().isOk());
	}

	@Test
	void anythingElseNeedsAToken() throws Exception {
		mvc.perform(get("/api/likes"))
			.andExpect(status().isUnauthorized())
			.andExpect(header().string("WWW-Authenticate", Matchers.startsWith("Bearer")));
		mvc.perform(get("/api/orders")).andExpect(status().isUnauthorized());
		mvc.perform(get("/api/me/token")).andExpect(status().isUnauthorized());
	}

	@Test
	void readingNeedsTheReadScope() throws Exception {
		mvc.perform(get("/api/likes").with(user("ada"))).andExpect(status().isForbidden());
		mvc.perform(get("/api/likes").with(user("ada", "SCOPE_store.read"))).andExpect(status().isOk());
	}

	@Test
	void changingNeedsTheWriteScope() throws Exception {
		mvc.perform(put("/api/likes/p-01").with(user("ada", "SCOPE_store.read"))).andExpect(status().isForbidden());
		mvc.perform(put("/api/likes/p-01").with(user("ada", "SCOPE_store.write"))).andExpect(status().is2xxSuccessful());
	}

	@Test
	void theCatalogueChangesOnlyForTheAdminRoleWithTheWriteScope() throws Exception {
		var create = post("/api/products").contentType(MediaType.APPLICATION_JSON).content(PRODUCT);

		mvc.perform(create.with(user("ada", "SCOPE_store.write"))).andExpect(status().isForbidden());
		mvc.perform(create.with(user("ada", "ROLE_store-admin"))).andExpect(status().isForbidden());
		mvc.perform(create.with(user("ada", "SCOPE_store.write", "ROLE_store-admin"))).andExpect(status().isCreated());
	}

	@Test
	void anOrderIsSeenOnlyByWhoeverPlacedIt() throws Exception {
		var address = """
			{"shippingAddress":{"fullName":"Ada","line1":"1 Way","city":"Bishkek","postalCode":"720000","country":"KG","phone":""},"newsletter":false}
			""";
		mvc.perform(put("/api/profile").with(user("ada", "SCOPE_store.write"))
			.contentType(MediaType.APPLICATION_JSON).content(address)).andExpect(status().isOk());

		String body = mvc.perform(post("/api/orders").with(user("ada", "SCOPE_store.write"))
				.contentType(MediaType.APPLICATION_JSON).content("{\"items\":[{\"productId\":\"p-02\",\"quantity\":1}]}"))
			.andExpect(status().isCreated())
			.andExpect(jsonPath("$.userId").value("ada"))
			.andReturn().getResponse().getContentAsString();
		String id = com.jayway.jsonpath.JsonPath.read(body, "$.id");

		mvc.perform(get("/api/orders/" + id).with(user("ada", "SCOPE_store.read"))).andExpect(status().isOk());
		// Someone else's order is missing, not forbidden: its existence is not theirs to learn.
		mvc.perform(get("/api/orders/" + id).with(user("eve", "SCOPE_store.read"))).andExpect(status().isNotFound());
		mvc.perform(post("/api/orders/" + id + "/cancel").with(user("eve", "SCOPE_store.write")))
			.andExpect(status().isNotFound());
	}
}
