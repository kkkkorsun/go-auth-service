package repository

import (
	"context"
	"time"

	"go-auth-service/internal/models"
)

type CreateRefreshTokenParams struct {
	UserID    int64
	Token     string
	ExpiresAt time.Time
}

type RefreshTokenRepository interface {
	Create(ctx context.Context, params CreateRefreshTokenParams) (*models.RefreshToken, error)
	GetByToken(ctx context.Context, token string) (*models.RefreshToken, error)
	DeleteByToken(ctx context.Context, token string) error
}
