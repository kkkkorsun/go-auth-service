package middleware

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go-auth-service/internal/auth"
)

func TestAuthMiddlewareRejectsMissingToken(t *testing.T) {
	t.Parallel()

	tokenManager := auth.NewTokenManager("test-secret", 15*time.Minute, 7*24*time.Hour)
	middleware := NewAuthMiddleware(tokenManager)

	handler := middleware.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("next handler should not be called")
	}))

	request := httptest.NewRequest(http.MethodGet, "/me", nil)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", recorder.Code)
	}
}

func TestAuthMiddlewareInjectsUserID(t *testing.T) {
	t.Parallel()

	tokenManager := auth.NewTokenManager("test-secret", 15*time.Minute, 7*24*time.Hour)
	token, err := tokenManager.GenerateAccessToken(42)
	if err != nil {
		t.Fatalf("generate access token: %v", err)
	}

	middleware := NewAuthMiddleware(tokenManager)

	handler := middleware.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID, ok := UserIDFromContext(r.Context())
		if !ok {
			t.Fatal("expected user id in context")
		}
		if userID != 42 {
			t.Fatalf("expected user id 42, got %d", userID)
		}

		w.WriteHeader(http.StatusOK)
	}))

	request := httptest.NewRequest(http.MethodGet, "/me", nil)
	request.Header.Set("Authorization", "Bearer "+token)
	recorder := httptest.NewRecorder()

	handler.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", recorder.Code)
	}
}
