package com.avtotet.api.orders;

import java.math.BigDecimal;
import java.time.Instant;
import java.util.List;

public record Order(
	String id,
	String userId,
	List<Line> items,
	BigDecimal total,
	Status status,
	ShippingAddress shipTo,
	Instant createdAt,
	/** The application that placed it (the token's client_id). */
	String placedBy) {

	public enum Status { PLACED, CANCELLED }

	public record Line(String productId, String name, String emoji, BigDecimal unitPrice, int quantity, BigDecimal subtotal) {
	}

	public record ShippingAddress(String fullName, String line1, String city, String postalCode, String country, String phone) {
	}

	Order withStatus(Status status) {
		return new Order(id, userId, items, total, status, shipTo, createdAt, placedBy);
	}
}
