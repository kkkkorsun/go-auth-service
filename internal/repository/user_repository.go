package repository

import (
	"context"

	"go-auth-service/internal/models"
)

type CreateUserParams struct {
	Email        string
	PasswordHash string
	Name         string
}

type UserRepository interface {
	Create(ctx context.Context, params CreateUserParams) (*models.User, error)
	GetByEmail(ctx context.Context, email string) (*models.User, error)
	GetByID(ctx context.Context, id int64) (*models.User, error)
}
