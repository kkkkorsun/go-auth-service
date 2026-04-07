package service

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"

	"go-auth-service/internal/auth"
	"go-auth-service/internal/models"
	"go-auth-service/internal/repository"
)

var ErrValidation = errors.New("validation failed")

const minPasswordLength = 8

type AuthService struct {
	users         repository.UserRepository
	refreshTokens repository.RefreshTokenRepository
}

type RegisterInput struct {
	Email    string
	Password string
	Name     string
}

func NewAuthService(users repository.UserRepository, refreshTokens repository.RefreshTokenRepository) *AuthService {
	return &AuthService{
		users:         users,
		refreshTokens: refreshTokens,
	}
}

func (s *AuthService) Register(ctx context.Context, input RegisterInput) (*models.User, error) {
	if err := validateRegisterInput(input); err != nil {
		return nil, err
	}

	passwordHash, err := auth.HashPassword(input.Password)
	if err != nil {
		return nil, fmt.Errorf("hash password: %w", err)
	}

	user, err := s.users.Create(ctx, repository.CreateUserParams{
		Email:        strings.TrimSpace(input.Email),
		PasswordHash: passwordHash,
		Name:         strings.TrimSpace(input.Name),
	})
	if err != nil {
		return nil, err
	}

	return user, nil
}

func validateRegisterInput(input RegisterInput) error {
	email := strings.TrimSpace(input.Email)
	name := strings.TrimSpace(input.Name)

	if name == "" {
		return ErrValidation
	}

	if len(input.Password) < minPasswordLength {
		return ErrValidation
	}

	parsedEmail, err := mail.ParseAddress(email)
	if err != nil || parsedEmail.Address != email {
		return ErrValidation
	}

	return nil
}
