package com.avtotet.api.catalog;

import java.math.BigDecimal;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Service;

import com.avtotet.api.web.ApiException;

/** An in-memory catalogue: the point of this example is the tokens, not the storage. */
@Service
public class ProductService {

	private final Map<String, Product> products = new ConcurrentHashMap<>();

	public ProductService() {
		seed("p-01", "Wireless Headphones", "Over-ear, noise cancelling, 30-hour battery.", "Electronics", "129.00", "🎧", 25);
		seed("p-02", "Mechanical Keyboard", "Hot-swappable switches, aluminium frame.", "Electronics", "89.50", "⌨️", 40);
		seed("p-03", "Smart Watch", "Heart rate, GPS and a week of battery.", "Electronics", "199.00", "⌚", 15);
		seed("p-04", "Espresso Machine", "15-bar pump with a steam wand.", "Home", "249.00", "☕", 8);
		seed("p-05", "Desk Lamp", "Dimmable LED with a warm-to-cool range.", "Home", "34.90", "💡", 60);
		seed("p-06", "Houseplant", "A low-maintenance monstera in a ceramic pot.", "Home", "27.00", "🪴", 30);
		seed("p-07", "Running Shoes", "Lightweight, breathable, cushioned.", "Sport", "110.00", "👟", 20);
		seed("p-08", "Yoga Mat", "6 mm, non-slip, with a carry strap.", "Sport", "29.99", "🧘", 50);
		seed("p-09", "Bicycle Helmet", "Ventilated shell, adjustable fit.", "Sport", "59.00", "🚴", 12);
		seed("p-10", "Paperback Novel", "A bestselling mystery, 420 pages.", "Books", "14.50", "📕", 100);
		seed("p-11", "Cookbook", "120 recipes from the Silk Road.", "Books", "32.00", "📗", 45);
		seed("p-12", "Backpack", "Water-resistant, 25 litres, laptop sleeve.", "Accessories", "74.00", "🎒", 35);
	}

	private void seed(String id, String name, String description, String category, String price, String emoji, int stock) {
		products.put(id, new Product(id, name, description, category, new BigDecimal(price), emoji, stock));
	}

	public List<Product> search(String query, String category) {
		String q = query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
		return products.values().stream()
			.filter(p -> category == null || category.isBlank() || p.category().equalsIgnoreCase(category))
			.filter(p -> q.isEmpty() || p.name().toLowerCase(Locale.ROOT).contains(q)
				|| p.description().toLowerCase(Locale.ROOT).contains(q))
			.sorted(Comparator.comparing(Product::id))
			.toList();
	}

	public List<String> categories() {
		return products.values().stream().map(Product::category).distinct().sorted().toList();
	}

	public Optional<Product> find(String id) {
		return Optional.ofNullable(products.get(id));
	}

	public Product get(String id) {
		return find(id).orElseThrow(() -> ApiException.notFound("product " + id));
	}

	public Product create(ProductInput input) {
		Product product = build("p-" + UUID.randomUUID().toString().substring(0, 8), input, null);
		products.put(product.id(), product);
		return product;
	}

	public Product update(String id, ProductInput input) {
		Product updated = build(id, input, get(id));
		products.put(id, updated);
		return updated;
	}

	public void delete(String id) {
		if (products.remove(id) == null) {
			throw ApiException.notFound("product " + id);
		}
	}

	/** Takes stock for an order, all or nothing. */
	public synchronized void reserve(Map<String, Integer> quantities) {
		for (var entry : quantities.entrySet()) {
			Product p = get(entry.getKey());
			if (p.stock() < entry.getValue()) {
				throw ApiException.conflict("only " + p.stock() + " of " + p.name() + " left");
			}
		}
		quantities.forEach((id, qty) -> products.computeIfPresent(id, (k, p) -> withStock(p, p.stock() - qty)));
	}

	public synchronized void release(Map<String, Integer> quantities) {
		quantities.forEach((id, qty) -> products.computeIfPresent(id, (k, p) -> withStock(p, p.stock() + qty)));
	}

	private static Product withStock(Product p, int stock) {
		return new Product(p.id(), p.name(), p.description(), p.category(), p.price(), p.emoji(), stock);
	}

	private static Product build(String id, ProductInput in, Product current) {
		String name = pick(in.name(), current == null ? null : current.name());
		BigDecimal price = in.price() != null ? in.price() : current == null ? null : current.price();
		if (name == null || name.isBlank()) {
			throw ApiException.badRequest("name is required");
		}
		if (price == null || price.signum() < 0) {
			throw ApiException.badRequest("price must be zero or more");
		}
		if (name.length() > 120 || length(in.description()) > 2000 || length(in.category()) > 60
			|| length(in.emoji()) > 16) {
			throw ApiException.badRequest("name, description, category or emoji is too long");
		}
		if (price.compareTo(new BigDecimal("1000000")) > 0 || price.scale() > 2) {
			throw ApiException.badRequest("price must be at most 1000000, in cents at most");
		}
		int stock = in.stock() != null ? in.stock() : current == null ? 0 : current.stock();
		if (stock < 0 || stock > 1_000_000) {
			throw ApiException.badRequest("stock must be between 0 and 1000000");
		}
		return new Product(id, name.trim(),
			pick(in.description(), current == null ? "" : current.description()),
			pick(in.category(), current == null ? "Other" : current.category()),
			price,
			pick(in.emoji(), current == null ? "📦" : current.emoji()),
			stock);
	}

	private static int length(String s) {
		return s == null ? 0 : s.length();
	}

	private static String pick(String value, String fallback) {
		return value == null || value.isBlank() ? fallback : value.trim();
	}
}
