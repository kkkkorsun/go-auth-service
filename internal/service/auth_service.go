package service

import (
	"context"
	"errors"
	"fmt"
	"net/mail"
	"strings"
	"time"

	"go-auth-service/internal/auth"
	"go-auth-service/internal/models"
	"go-auth-service/internal/repository"
)

var ErrValidation = errors.New("validation failed")
var ErrInvalidCredentials = errors.New("invalid credentials")
var ErrInvalidRefreshToken = errors.New("invalid refresh token")

const minPasswordLength = 8

type AuthService struct {
	users         repository.UserRepository
	refreshTokens repository.RefreshTokenRepository
	tokenManager  *auth.TokenManager
}

type RegisterInput struct {
	Email    string
	Password string
	Name     string
}

type LoginInput struct {
	Email    string
	Password string
}

type TokenPair struct {
	AccessToken  string
	RefreshToken string
}

func NewAuthService(users repository.UserRepository, refreshTokens repository.RefreshTokenRepository, tokenManager *auth.TokenManager) *AuthService {
	return &AuthService{
		users:         users,
		refreshTokens: refreshTokens,
		tokenManager:  tokenManager,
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

func (s *AuthService) Login(ctx context.Context, input LoginInput) (*TokenPair, error) {
	email := strings.TrimSpace(input.Email)
	if email == "" || input.Password == "" {
		return nil, ErrValidation
	}

	user, err := s.users.GetByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrInvalidCredentials
		}

		return nil, err
	}

	if err := auth.ComparePassword(user.PasswordHash, input.Password); err != nil {
		return nil, ErrInvalidCredentials
	}

	if s.tokenManager == nil {
		return nil, errors.New("token manager is not configured")
	}

	accessToken, err := s.tokenManager.GenerateAccessToken(user.ID)
	if err != nil {
		return nil, fmt.Errorf("generate access token: %w", err)
	}

	refreshToken, expiresAt, err := s.tokenManager.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	if s.refreshTokens == nil {
		return nil, errors.New("refresh token repository is not configured")
	}

	if _, err := s.refreshTokens.Create(ctx, repository.CreateRefreshTokenParams{
		UserID:    user.ID,
		Token:     refreshToken,
		ExpiresAt: expiresAt,
	}); err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: refreshToken,
	}, nil
}

func (s *AuthService) GetUserByID(ctx context.Context, userID int64) (*models.User, error) {
	return s.users.GetByID(ctx, userID)
}

func (s *AuthService) Refresh(ctx context.Context, refreshToken string) (*TokenPair, error) {
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return nil, ErrValidation
	}

	storedToken, err := s.refreshTokens.GetByToken(ctx, refreshToken)
	if err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return nil, ErrInvalidRefreshToken
		}

		return nil, err
	}

	if storedToken.ExpiresAt.Before(time.Now().UTC()) {
		return nil, ErrInvalidRefreshToken
	}

	if s.tokenManager == nil {
		return nil, errors.New("token manager is not configured")
	}

	accessToken, err := s.tokenManager.GenerateAccessToken(storedToken.UserID)
	if err != nil {
		return nil, fmt.Errorf("generate access token: %w", err)
	}

	newRefreshToken, expiresAt, err := s.tokenManager.GenerateRefreshToken()
	if err != nil {
		return nil, fmt.Errorf("generate refresh token: %w", err)
	}

	if err := s.refreshTokens.DeleteByToken(ctx, refreshToken); err != nil {
		return nil, err
	}

	if _, err := s.refreshTokens.Create(ctx, repository.CreateRefreshTokenParams{
		UserID:    storedToken.UserID,
		Token:     newRefreshToken,
		ExpiresAt: expiresAt,
	}); err != nil {
		return nil, err
	}

	return &TokenPair{
		AccessToken:  accessToken,
		RefreshToken: newRefreshToken,
	}, nil
}

func (s *AuthService) Logout(ctx context.Context, refreshToken string) error {
	refreshToken = strings.TrimSpace(refreshToken)
	if refreshToken == "" {
		return ErrValidation
	}

	if err := s.refreshTokens.DeleteByToken(ctx, refreshToken); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			return ErrInvalidRefreshToken
		}

		return err
	}

	return nil
}
