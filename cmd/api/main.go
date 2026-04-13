package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go-auth-service/internal/auth"
	"go-auth-service/internal/config"
	"go-auth-service/internal/http/handlers"
	"go-auth-service/internal/http/middleware"
	"go-auth-service/internal/service"
	"go-auth-service/internal/storage/postgres"
)

const (
	accessTokenTTL  = 15 * time.Minute
	refreshTokenTTL = 7 * 24 * time.Hour
)

func main() {
	cfg := config.Load()
	ctx := context.Background()

	pool, err := postgres.NewPool(ctx, cfg.DatabaseURL)
	if err != nil {
		log.Fatalf("connect to database: %v", err)
	}
	defer pool.Close()

	userRepository := postgres.NewUserRepository(pool)
	refreshTokenRepository := postgres.NewRefreshTokenRepository(pool)
	tokenManager := auth.NewTokenManager(cfg.JWTSecret, accessTokenTTL, refreshTokenTTL)
	authService := service.NewAuthService(userRepository, refreshTokenRepository, tokenManager)
	authHandler := handlers.NewAuthHandler(authService)
	authMiddleware := middleware.NewAuthMiddleware(tokenManager)

	server := &http.Server{
		Addr:              cfg.HTTPAddress,
		Handler:           newRouter(authHandler, authMiddleware),
		ReadHeaderTimeout: 5 * time.Second,
	}

	go func() {
		log.Printf("starting http server on %s", cfg.HTTPAddress)
		if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server failed: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := server.Shutdown(ctx); err != nil {
		log.Printf("shutdown error: %v", err)
	}
}
