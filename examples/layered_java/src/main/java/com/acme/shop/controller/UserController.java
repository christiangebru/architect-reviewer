package com.acme.shop.controller;

import com.acme.shop.service.UserService;

public class UserController {
    private final UserService users;

    public UserController(UserService users) {
        this.users = users;
    }
}
