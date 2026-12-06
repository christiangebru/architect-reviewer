package handler

import (
	"net/http"

	svc "github.com/acme/shop/internal/service"
)

func Orders(w http.ResponseWriter, r *http.Request) { svc.ListOrders() }
