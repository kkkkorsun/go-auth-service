package service

import (
	"context"
	"errors"
	"testing"
	"time"

	"go-auth-service/internal/auth"
	"go-auth-service/internal/models"
	"go-auth-service/internal/repository"
)

func TestAuthServiceRegisterSuccess(t *testing.T) {
	users := &stubUserRepository{
		createFn: func(_ context.Context, params repository.CreateUserParams) (*models.User, error) {
			if params.Email != "user@example.com" {
				t.Fatalf("unexpected email: %s", params.Email)
			}
			if params.Name != "Pavel" {
				t.Fatalf("unexpected name: %s", params.Name)
			}
			if params.PasswordHash == "" {
				t.Fatal("expected password hash to be set")
			}

			return &models.User{
				ID:           1,
				Email:        params.Email,
				PasswordHash: params.PasswordHash,
				Name:         params.Name,
			}, nil
		},
	}

	service := NewAuthService(users, nil, nil)

	user, err := service.Register(context.Background(), RegisterInput{
		Email:    "user@example.com",
		Password: "secret123",
		Name:     "Pavel",
	})
	if err != nil {
		t.Fatalf("register returned error: %v", err)
	}

	if user.ID != 1 {
		t.Fatalf("expected user id 1, got %d", user.ID)
	}
}

func TestAuthServiceRegisterValidation(t *testing.T) {
	service := NewAuthService(&stubUserRepository{}, nil, nil)

	_, err := service.Register(context.Background(), RegisterInput{
		Email:    "invalid-email",
		Password: "short",
		Name:     "",
	})
	if !errors.Is(err, ErrValidation) {
		t.Fatalf("expected ErrValidation, got %v", err)
	}
}

func TestAuthServiceRegisterDuplicateEmail(t *testing.T) {
	users := &stubUserRepository{
		createFn: func(_ context.Context, params repository.CreateUserParams) (*models.User, error) {
			return nil, repository.ErrAlreadyExists
		},
	}

	service := NewAuthService(users, nil, nil)

	_, err := service.Register(context.Background(), RegisterInput{
		Email:    "user@example.com",
		Password: "secret123",
		Name:     "Pavel",
	})
	if !errors.Is(err, repository.ErrAlreadyExists) {
		t.Fatalf("expected repository.ErrAlreadyExists, got %v", err)
	}
}

func TestAuthServiceLoginSuccess(t *testing.T) {
	passwordHash, err := auth.HashPassword("secret123")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	users := &stubUserRepository{
		getByEmailFn: func(_ context.Context, email string) (*models.User, error) {
			return &models.User{
				ID:           11,
				Email:        email,
				PasswordHash: passwordHash,
				Name:         "Pavel",
			}, nil
		},
	}

	refreshTokens := &stubRefreshTokenRepository{
		createFn: func(_ context.Context, params repository.CreateRefreshTokenParams) (*models.RefreshToken, error) {
			if params.UserID != 11 {
				t.Fatalf("unexpected user id: %d", params.UserID)
			}
			if params.Token == "" {
				t.Fatal("expected refresh token to be created")
			}
			if params.ExpiresAt.Before(time.Now()) {
				t.Fatal("expected refresh token expiration in the future")
			}

			return &models.RefreshToken{
				ID:        7,
				UserID:    params.UserID,
				Token:     params.Token,
				ExpiresAt: params.ExpiresAt,
			}, nil
		},
	}

	tokenManager := auth.NewTokenManager("test-secret", 15*time.Minute, 7*24*time.Hour)
	service := NewAuthService(users, refreshTokens, tokenManager)

	tokens, err := service.Login(context.Background(), LoginInput{
		Email:    "user@example.com",
		Password: "secret123",
	})
	if err != nil {
		t.Fatalf("login returned error: %v", err)
	}

	if tokens.AccessToken == "" {
		t.Fatal("expected access token")
	}
	if tokens.RefreshToken == "" {
		t.Fatal("expected refresh token")
	}
}

func TestAuthServiceLoginInvalidCredentials(t *testing.T) {
	passwordHash, err := auth.HashPassword("secret123")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	users := &stubUserRepository{
		getByEmailFn: func(_ context.Context, email string) (*models.User, error) {
			return &models.User{
				ID:           11,
				Email:        email,
				PasswordHash: passwordHash,
				Name:         "Pavel",
			}, nil
		},
	}

	tokenManager := auth.NewTokenManager("test-secret", 15*time.Minute, 7*24*time.Hour)
	service := NewAuthService(users, &stubRefreshTokenRepository{}, tokenManager)

	_, err = service.Login(context.Background(), LoginInput{
		Email:    "user@example.com",
		Password: "wrong-password",
	})
	if !errors.Is(err, ErrInvalidCredentials) {
		t.Fatalf("expected ErrInvalidCredentials, got %v", err)
	}
}

func TestAuthServiceRefreshSuccess(t *testing.T) {
	deletedToken := ""
	createdToken := ""

	refreshTokens := &stubRefreshTokenRepository{
		getByTokenFn: func(_ context.Context, token string) (*models.RefreshToken, error) {
			return &models.RefreshToken{
				ID:        5,
				UserID:    11,
				Token:     token,
				ExpiresAt: time.Now().Add(10 * time.Minute),
			}, nil
		},
		deleteByTokenFn: func(_ context.Context, token string) error {
			deletedToken = token
			return nil
		},
		createFn: func(_ context.Context, params repository.CreateRefreshTokenParams) (*models.RefreshToken, error) {
			createdToken = params.Token
			return &models.RefreshToken{
				ID:        6,
				UserID:    params.UserID,
				Token:     params.Token,
				ExpiresAt: params.ExpiresAt,
			}, nil
		},
	}

	tokenManager := auth.NewTokenManager("test-secret", 15*time.Minute, 7*24*time.Hour)
	service := NewAuthService(&stubUserRepository{}, refreshTokens, tokenManager)

	tokens, err := service.Refresh(context.Background(), "old-refresh-token")
	if err != nil {
		t.Fatalf("refresh returned error: %v", err)
	}

	if deletedToken != "old-refresh-token" {
		t.Fatalf("expected old token to be deleted, got %s", deletedToken)
	}
	if createdToken == "" {
		t.Fatal("expected new refresh token to be created")
	}
	if createdToken == "old-refresh-token" {
		t.Fatal("expected refresh token rotation")
	}
	if tokens.AccessToken == "" || tokens.RefreshToken == "" {
		t.Fatal("expected new token pair")
	}
}

func TestAuthServiceRefreshInvalidToken(t *testing.T) {
	refreshTokens := &stubRefreshTokenRepository{
		getByTokenFn: func(_ context.Context, token string) (*models.RefreshToken, error) {
			return nil, repository.ErrNotFound
		},
	}

	tokenManager := auth.NewTokenManager("test-secret", 15*time.Minute, 7*24*time.Hour)
	service := NewAuthService(&stubUserRepository{}, refreshTokens, tokenManager)

	_, err := service.Refresh(context.Background(), "missing-token")
	if !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}
}

func TestAuthServiceLogoutSuccess(t *testing.T) {
	deletedToken := ""

	refreshTokens := &stubRefreshTokenRepository{
		deleteByTokenFn: func(_ context.Context, token string) error {
			deletedToken = token
			return nil
		},
	}

	service := NewAuthService(&stubUserRepository{}, refreshTokens, nil)

	if err := service.Logout(context.Background(), "refresh-token"); err != nil {
		t.Fatalf("logout returned error: %v", err)
	}

	if deletedToken != "refresh-token" {
		t.Fatalf("expected token to be deleted, got %s", deletedToken)
	}
}

func TestAuthServiceLogoutInvalidToken(t *testing.T) {
	refreshTokens := &stubRefreshTokenRepository{
		deleteByTokenFn: func(_ context.Context, token string) error {
			return repository.ErrNotFound
		},
	}

	service := NewAuthService(&stubUserRepository{}, refreshTokens, nil)

	err := service.Logout(context.Background(), "missing-token")
	if !errors.Is(err, ErrInvalidRefreshToken) {
		t.Fatalf("expected ErrInvalidRefreshToken, got %v", err)
	}
}

type stubUserRepository struct {
	createFn     func(ctx context.Context, params repository.CreateUserParams) (*models.User, error)
	getByEmailFn func(ctx context.Context, email string) (*models.User, error)
}

func (r *stubUserRepository) Create(ctx context.Context, params repository.CreateUserParams) (*models.User, error) {
	if r.createFn != nil {
		return r.createFn(ctx, params)
	}

	return nil, nil
}

func (r *stubUserRepository) GetByEmail(ctx context.Context, email string) (*models.User, error) {
	if r.getByEmailFn != nil {
		return r.getByEmailFn(ctx, email)
	}

	return nil, repository.ErrNotFound
}

func (r *stubUserRepository) GetByID(context.Context, int64) (*models.User, error) {
	return nil, repository.ErrNotFound
}

type stubRefreshTokenRepository struct {
	createFn        func(ctx context.Context, params repository.CreateRefreshTokenParams) (*models.RefreshToken, error)
	getByTokenFn    func(ctx context.Context, token string) (*models.RefreshToken, error)
	deleteByTokenFn func(ctx context.Context, token string) error
}

func (r *stubRefreshTokenRepository) Create(ctx context.Context, params repository.CreateRefreshTokenParams) (*models.RefreshToken, error) {
	if r.createFn != nil {
		return r.createFn(ctx, params)
	}

	return nil, nil
}

func (r *stubRefreshTokenRepository) GetByToken(ctx context.Context, token string) (*models.RefreshToken, error) {
	if r.getByTokenFn != nil {
		return r.getByTokenFn(ctx, token)
	}

	return nil, repository.ErrNotFound
}

func (r *stubRefreshTokenRepository) DeleteByToken(ctx context.Context, token string) error {
	if r.deleteByTokenFn != nil {
		return r.deleteByTokenFn(ctx, token)
	}

	return repository.ErrNotFound
}
