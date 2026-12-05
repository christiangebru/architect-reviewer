package com.acme.shop.repository;

import com.acme.shop.model.Order;
import jakarta.persistence.EntityManager;

public class OrderRepository {
    private EntityManager em;

    public Order findById(long id) {
        return em.find(Order.class, id);
    }
}
