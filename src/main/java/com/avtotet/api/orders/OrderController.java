package com.avtotet.api.orders;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import com.avtotet.api.catalog.Product;
import com.avtotet.api.catalog.ProductService;
import com.avtotet.api.profile.ProfileController;
import com.avtotet.api.security.Authorize;
import com.avtotet.api.web.ApiException;

@RestController
@RequestMapping("/api/orders")
public class OrderController {

	public record PlaceOrder(List<Item> items) {
		public record Item(String productId, int quantity) {
		}
	}

	private static final int MAX_LINES = 50;

	private final Map<String, Order> orders = new ConcurrentHashMap<>();
	private final ProductService products;
	private final ProfileController profiles;

	public OrderController(ProductService products, ProfileController profiles) {
		this.products = products;
		this.profiles = profiles;
	}

	@GetMapping
	@Authorize.Read
	public List<Order> list(@AuthenticationPrincipal Jwt jwt) {
		return orders.values().stream()
			.filter(o -> o.userId().equals(jwt.getSubject()))
			.sorted(Comparator.comparing(Order::createdAt).reversed())
			.toList();
	}

	@GetMapping("/{id}")
	@Authorize.Read
	public Order get(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
		Order order = orders.get(id);
		// Someone else's order is answered as missing, not forbidden: its existence is not ours to tell.
		if (order == null || !order.userId().equals(jwt.getSubject())) {
			throw ApiException.notFound("order " + id);
		}
		return order;
	}

	@PostMapping
	@ResponseStatus(HttpStatus.CREATED)
	@Authorize.Write
	public Order place(@AuthenticationPrincipal Jwt jwt, @RequestBody PlaceOrder request) {
		if (request == null || request.items() == null || request.items().isEmpty()) {
			throw ApiException.badRequest("an order needs at least one item");
		}
		if (request.items().size() > MAX_LINES) {
			throw ApiException.badRequest("an order holds at most " + MAX_LINES + " items");
		}
		Map<String, Integer> quantities = new LinkedHashMap<>();
		for (var item : request.items()) {
			if (item == null || item.productId() == null || item.productId().isBlank()) {
				throw ApiException.badRequest("each item names a productId");
			}
			if (item.quantity() < 1 || item.quantity() > 99) {
				throw ApiException.badRequest("quantity must be between 1 and 99");
			}
			quantities.merge(item.productId(), item.quantity(), Integer::sum);
		}
		if (quantities.values().stream().anyMatch(quantity -> quantity > 99)) {
			throw ApiException.badRequest("quantity must be between 1 and 99");
		}

		var shipTo = profiles.shippingAddressOf(jwt);
		if (shipTo == null) {
			throw ApiException.badRequest("add a shipping address to your profile first");
		}

		products.reserve(quantities);
		List<Order.Line> lines = quantities.entrySet().stream().map(e -> {
			Product p = products.get(e.getKey());
			return new Order.Line(p.id(), p.name(), p.emoji(), p.price(), e.getValue(),
				p.price().multiply(BigDecimal.valueOf(e.getValue())));
		}).toList();
		BigDecimal total = lines.stream().map(Order.Line::subtotal).reduce(BigDecimal.ZERO, BigDecimal::add);

		Order order = new Order("o-" + UUID.randomUUID().toString().substring(0, 8), jwt.getSubject(), lines, total,
			Order.Status.PLACED, shipTo, Instant.now(), jwt.getClaimAsString("client_id"));
		orders.put(order.id(), order);
		return order;
	}

	@PostMapping("/{id}/cancel")
	@Authorize.Write
	public Order cancel(@AuthenticationPrincipal Jwt jwt, @PathVariable String id) {
		Order order = get(jwt, id);
		if (order.status() != Order.Status.PLACED) {
			throw ApiException.conflict("the order is already " + order.status().name().toLowerCase());
		}
		Order cancelled = order.withStatus(Order.Status.CANCELLED);
		// Only the order as read: of two cancels at once, one wins, so the stock goes back once.
		if (!orders.replace(id, order, cancelled)) {
			throw ApiException.conflict("the order changed; try again");
		}
		Map<String, Integer> quantities = new LinkedHashMap<>();
		order.items().forEach(line -> quantities.put(line.productId(), line.quantity()));
		products.release(quantities);
		return cancelled;
	}
}
