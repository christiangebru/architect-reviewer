package main

import (
	"log"

	"github.com/acme/shop/internal/handler"
)

func main() {
	log.Println(handler.Routes())
}
