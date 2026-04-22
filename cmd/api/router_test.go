package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go-auth-service/internal/auth"
	"go-auth-service/internal/http/handlers"
	"go-auth-service/internal/http/middleware"
	"go-auth-service/internal/models"
	"go-auth-service/internal/repository"
	"go-auth-service/internal/service"
)

func TestAuthFlow(t *testing.T) {
	userRepo := newMemoryUserRepository()
	refreshRepo := newMemoryRefreshTokenRepository()
	tokenManager := auth.NewTokenManager("test-secret", 15*time.Minute, 7*24*time.Hour)
	authService := service.NewAuthService(userRepo, refreshRepo, tokenManager)
	authHandler := handlers.NewAuthHandler(authService)
	authMiddleware := middleware.NewAuthMiddleware(tokenManager)
	router := newRouter(authHandler, authMiddleware)

	registerRecorder := performJSONRequest(t, router, http.MethodPost, "/auth/register", map[string]string{
		"email":    "user@example.com",
		"password": "secret123",
		"name":     "Pavel",
	})
	if registerRecorder.Code != http.StatusCreated {
		t.Fatalf("expected register status 201, got %d", registerRecorder.Code)
	}

	loginRecorder := performJSONRequest(t, router, http.MethodPost, "/auth/login", map[string]string{
		"email":    "user@example.com",
		"password": "secret123",
	})
	if loginRecorder.Code != http.StatusOK {
		t.Fatalf("expected login status 200, got %d", loginRecorder.Code)
	}

	var loginResponse struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
	}
	if err := json.Unmarshal(loginRecorder.Body.Bytes(), &loginResponse); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if loginResponse.AccessToken == "" || loginResponse.RefreshToken == "" {
		t.Fatal("expected token pair in login response")
	}

	meRequest := httptest.NewRequest(http.MethodGet, "/me", nil)
	meRequest.Header.Set("Authorization", "Bearer "+loginResponse.AccessToken)
	meRecorder := httptest.NewRecorder()
	router.ServeHTTP(meRecorder, meRequest)
	if meRecorder.Code != http.StatusOK {
		t.Fatalf("expected me status 200, got %d", meRecorder.Code)
	}

	refreshRecorder := performJSONRequest(t, router, http.MethodPost, "/auth/refresh", map[string]string{
		"refreshToken": loginResponse.RefreshToken,
	})
	if refreshRecorder.Code != http.StatusOK {
		t.Fatalf("expected refresh status 200, got %d", refreshRecorder.Code)
	}

	var refreshResponse struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
	}
	if err := json.Unmarshal(refreshRecorder.Body.Bytes(), &refreshResponse); err != nil {
		t.Fatalf("decode refresh response: %v", err)
	}
	if refreshResponse.RefreshToken == loginResponse.RefreshToken {
		t.Fatal("expected refresh token rotation")
	}

	logoutRecorder := performJSONRequest(t, router, http.MethodPost, "/auth/logout", map[string]string{
		"refreshToken": refreshResponse.RefreshToken,
	})
	if logoutRecorder.Code != http.StatusNoContent {
		t.Fatalf("expected logout status 204, got %d", logoutRecorder.Code)
	}
}

func performJSONRequest(t *testing.T, handler http.Handler, method, path string, payload any) *httptest.ResponseRecorder {
	t.Helper()

	body, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal request body: %v", err)
	}

	request := httptest.NewRequest(method, path, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)

	return recorder
}

type memoryUserRepository struct {
	nextID     int64
	users      map[int64]*models.User
	emailIndex map[string]int64
}

func newMemoryUserRepository() *memoryUserRepository {
	return &memoryUserRepository{
		nextID:     1,
		users:      make(map[int64]*models.User),
		emailIndex: make(map[string]int64),
	}
}

func (r *memoryUserRepository) Create(_ context.Context, params repository.CreateUserParams) (*models.User, error) {
	if _, exists := r.emailIndex[params.Email]; exists {
		return nil, repository.ErrAlreadyExists
	}

	user := &models.User{
		ID:           r.nextID,
		Email:        params.Email,
		PasswordHash: params.PasswordHash,
		Name:         params.Name,
		CreatedAt:    time.Now().UTC(),
	}

	r.users[user.ID] = user
	r.emailIndex[user.Email] = user.ID
	r.nextID++

	return user, nil
}

func (r *memoryUserRepository) GetByEmail(_ context.Context, email string) (*models.User, error) {
	userID, exists := r.emailIndex[email]
	if !exists {
		return nil, repository.ErrNotFound
	}

	return r.users[userID], nil
}

func (r *memoryUserRepository) GetByID(_ context.Context, id int64) (*models.User, error) {
	user, exists := r.users[id]
	if !exists {
		return nil, repository.ErrNotFound
	}

	return user, nil
}

type memoryRefreshTokenRepository struct {
	nextID int64
	tokens map[string]*models.RefreshToken
}

func newMemoryRefreshTokenRepository() *memoryRefreshTokenRepository {
	return &memoryRefreshTokenRepository{
		nextID: 1,
		tokens: make(map[string]*models.RefreshToken),
	}
}

func (r *memoryRefreshTokenRepository) Create(_ context.Context, params repository.CreateRefreshTokenParams) (*models.RefreshToken, error) {
	if _, exists := r.tokens[params.Token]; exists {
		return nil, repository.ErrAlreadyExists
	}

	token := &models.RefreshToken{
		ID:        r.nextID,
		UserID:    params.UserID,
		Token:     params.Token,
		ExpiresAt: params.ExpiresAt,
		CreatedAt: time.Now().UTC(),
	}

	r.tokens[token.Token] = token
	r.nextID++

	return token, nil
}

func (r *memoryRefreshTokenRepository) GetByToken(_ context.Context, token string) (*models.RefreshToken, error) {
	refreshToken, exists := r.tokens[token]
	if !exists {
		return nil, repository.ErrNotFound
	}

	return refreshToken, nil
}

func (r *memoryRefreshTokenRepository) DeleteByToken(_ context.Context, token string) error {
	if _, exists := r.tokens[token]; !exists {
		return repository.ErrNotFound
	}

	delete(r.tokens, token)
	return nil
}
