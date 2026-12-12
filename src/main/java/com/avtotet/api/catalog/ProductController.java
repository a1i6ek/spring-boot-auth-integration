package com.avtotet.api.catalog;

import java.util.List;

import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.avtotet.api.security.Authorize;

@RestController
@RequestMapping("/api")
public class ProductController {

	private final ProductService products;

	public ProductController(ProductService products) {
		this.products = products;
	}

	@GetMapping("/products")
	public List<Product> list(@RequestParam(required = false) String q, @RequestParam(required = false) String category) {
		return products.search(q, category);
	}

	@GetMapping("/categories")
	public List<String> categories() {
		return products.categories();
	}

	@GetMapping("/products/{id}")
	public Product get(@PathVariable String id) {
		return products.get(id);
	}

	@PostMapping("/products")
	@ResponseStatus(HttpStatus.CREATED)
	@Authorize.CatalogAdmin
	public Product create(@RequestBody ProductInput input) {
		return products.create(input);
	}

	@PutMapping("/products/{id}")
	@Authorize.CatalogAdmin
	public Product update(@PathVariable String id, @RequestBody ProductInput input) {
		return products.update(id, input);
	}

	@DeleteMapping("/products/{id}")
	@ResponseStatus(HttpStatus.NO_CONTENT)
	@Authorize.CatalogAdmin
	public void delete(@PathVariable String id) {
		products.delete(id);
	}
}
