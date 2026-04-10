package main

import (
	"net/http"

	"go-auth-service/internal/http/handlers"

	"github.com/go-chi/chi/v5"
)

func newRouter(authHandler *handlers.AuthHandler) http.Handler {
	router := chi.NewRouter()

	router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	router.Post("/auth/register", authHandler.Register)
	router.Post("/auth/login", authHandler.Login)

	return router
}
