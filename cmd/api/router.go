package main

import (
	"net/http"

	"go-auth-service/internal/http/handlers"
	"go-auth-service/internal/http/middleware"

	"github.com/go-chi/chi/v5"
)

func newRouter(authHandler *handlers.AuthHandler, authMiddleware *middleware.AuthMiddleware) http.Handler {
	router := chi.NewRouter()

	router.Get("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	router.Post("/auth/register", authHandler.Register)
	router.Post("/auth/login", authHandler.Login)
	router.Post("/auth/refresh", authHandler.Refresh)
	router.Post("/auth/logout", authHandler.Logout)
	router.With(authMiddleware.RequireAuth).Get("/me", authHandler.Me)

	return router
}
