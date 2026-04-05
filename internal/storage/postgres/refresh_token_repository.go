package postgres

import (
	"context"
	"errors"
	"fmt"

	"go-auth-service/internal/models"
	"go-auth-service/internal/repository"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type RefreshTokenRepository struct {
	pool *pgxpool.Pool
}

func NewRefreshTokenRepository(pool *pgxpool.Pool) *RefreshTokenRepository {
	return &RefreshTokenRepository{pool: pool}
}

func (r *RefreshTokenRepository) Create(ctx context.Context, params repository.CreateRefreshTokenParams) (*models.RefreshToken, error) {
	query := `
		INSERT INTO refresh_tokens (user_id, token, expires_at)
		VALUES ($1, $2, $3)
		RETURNING id, user_id, token, expires_at, created_at
	`

	token := &models.RefreshToken{}
	err := r.pool.QueryRow(ctx, query, params.UserID, params.Token, params.ExpiresAt).
		Scan(&token.ID, &token.UserID, &token.Token, &token.ExpiresAt, &token.CreatedAt)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, repository.ErrAlreadyExists
		}

		return nil, fmt.Errorf("create refresh token: %w", err)
	}

	return token, nil
}

func (r *RefreshTokenRepository) GetByToken(ctx context.Context, tokenValue string) (*models.RefreshToken, error) {
	query := `
		SELECT id, user_id, token, expires_at, created_at
		FROM refresh_tokens
		WHERE token = $1
	`

	token := &models.RefreshToken{}
	err := r.pool.QueryRow(ctx, query, tokenValue).
		Scan(&token.ID, &token.UserID, &token.Token, &token.ExpiresAt, &token.CreatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, repository.ErrNotFound
		}

		return nil, fmt.Errorf("get refresh token: %w", err)
	}

	return token, nil
}

func (r *RefreshTokenRepository) DeleteByToken(ctx context.Context, tokenValue string) error {
	query := `DELETE FROM refresh_tokens WHERE token = $1`

	result, err := r.pool.Exec(ctx, query, tokenValue)
	if err != nil {
		return fmt.Errorf("delete refresh token: %w", err)
	}

	if result.RowsAffected() == 0 {
		return repository.ErrNotFound
	}

	return nil
}
