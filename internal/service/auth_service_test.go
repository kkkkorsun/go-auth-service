package service

import (
	"context"
	"errors"
	"testing"

	"go-auth-service/internal/models"
	"go-auth-service/internal/repository"
)

func TestAuthServiceRegisterSuccess(t *testing.T) {
	t.Parallel()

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

	service := NewAuthService(users, nil)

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
	t.Parallel()

	service := NewAuthService(&stubUserRepository{}, nil)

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
	t.Parallel()

	users := &stubUserRepository{
		createFn: func(_ context.Context, params repository.CreateUserParams) (*models.User, error) {
			return nil, repository.ErrAlreadyExists
		},
	}

	service := NewAuthService(users, nil)

	_, err := service.Register(context.Background(), RegisterInput{
		Email:    "user@example.com",
		Password: "secret123",
		Name:     "Pavel",
	})
	if !errors.Is(err, repository.ErrAlreadyExists) {
		t.Fatalf("expected repository.ErrAlreadyExists, got %v", err)
	}
}

type stubUserRepository struct {
	createFn func(ctx context.Context, params repository.CreateUserParams) (*models.User, error)
}

func (r *stubUserRepository) Create(ctx context.Context, params repository.CreateUserParams) (*models.User, error) {
	if r.createFn != nil {
		return r.createFn(ctx, params)
	}

	return nil, nil
}

func (r *stubUserRepository) GetByEmail(context.Context, string) (*models.User, error) {
	return nil, repository.ErrNotFound
}

func (r *stubUserRepository) GetByID(context.Context, int64) (*models.User, error) {
	return nil, repository.ErrNotFound
}
