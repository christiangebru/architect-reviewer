package com.acme.shop.service;

import com.acme.shop.model.Order;
import com.acme.shop.repository.OrderRepository;

public class OrderService {
    private final OrderRepository repository;

    public OrderService(OrderRepository repository) {
        this.repository = repository;
    }

    public Order find(long id) {
        return repository.findById(id);
    }
}
