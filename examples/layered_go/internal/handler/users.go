package handler

import "github.com/acme/shop/internal/service"

func Users() { service.ListUsers() }

func Routes() string { return "/orders,/users" }
