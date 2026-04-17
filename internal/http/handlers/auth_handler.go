package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"go-auth-service/internal/http/middleware"
	"go-auth-service/internal/http/response"
	"go-auth-service/internal/repository"
	"go-auth-service/internal/service"
)

type AuthHandler struct {
	authService *service.AuthService
}

type registerRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
	Name     string `json:"name"`
}

type loginRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

type refreshRequest struct {
	RefreshToken string `json:"refreshToken"`
}

type userResponse struct {
	ID        int64  `json:"id"`
	Email     string `json:"email"`
	Name      string `json:"name"`
	CreatedAt string `json:"createdAt"`
}

type registerResponse struct {
	User userResponse `json:"user"`
}

type tokenResponse struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
}

func NewAuthHandler(authService *service.AuthService) *AuthHandler {
	return &AuthHandler{authService: authService}
}

func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
	var request registerRequest

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	user, err := h.authService.Register(r.Context(), service.RegisterInput{
		Email:    request.Email,
		Password: request.Password,
		Name:     request.Name,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrValidation):
			response.WriteError(w, http.StatusBadRequest, "invalid register payload")
		case errors.Is(err, repository.ErrAlreadyExists):
			response.WriteError(w, http.StatusConflict, "email already exists")
		default:
			response.WriteError(w, http.StatusInternalServerError, "internal server error")
		}

		return
	}

	response.WriteJSON(w, http.StatusCreated, registerResponse{
		User: userResponse{
			ID:        user.ID,
			Email:     user.Email,
			Name:      user.Name,
			CreatedAt: user.CreatedAt.UTC().Format(http.TimeFormat),
		},
	})
}

func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
	var request loginRequest

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	tokens, err := h.authService.Login(r.Context(), service.LoginInput{
		Email:    request.Email,
		Password: request.Password,
	})
	if err != nil {
		switch {
		case errors.Is(err, service.ErrValidation):
			response.WriteError(w, http.StatusBadRequest, "invalid login payload")
		case errors.Is(err, service.ErrInvalidCredentials):
			response.WriteError(w, http.StatusUnauthorized, "invalid credentials")
		default:
			response.WriteError(w, http.StatusInternalServerError, "internal server error")
		}

		return
	}

	response.WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
	})
}

func (h *AuthHandler) Me(w http.ResponseWriter, r *http.Request) {
	userID, ok := middleware.UserIDFromContext(r.Context())
	if !ok {
		response.WriteError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	user, err := h.authService.GetUserByID(r.Context(), userID)
	if err != nil {
		switch {
		case errors.Is(err, repository.ErrNotFound):
			response.WriteError(w, http.StatusNotFound, "user not found")
		default:
			response.WriteError(w, http.StatusInternalServerError, "internal server error")
		}

		return
	}

	response.WriteJSON(w, http.StatusOK, registerResponse{
		User: userResponse{
			ID:        user.ID,
			Email:     user.Email,
			Name:      user.Name,
			CreatedAt: user.CreatedAt.UTC().Format(http.TimeFormat),
		},
	})
}

func (h *AuthHandler) Refresh(w http.ResponseWriter, r *http.Request) {
	var request refreshRequest

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	tokens, err := h.authService.Refresh(r.Context(), request.RefreshToken)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrValidation):
			response.WriteError(w, http.StatusBadRequest, "invalid refresh payload")
		case errors.Is(err, service.ErrInvalidRefreshToken):
			response.WriteError(w, http.StatusUnauthorized, "invalid refresh token")
		default:
			response.WriteError(w, http.StatusInternalServerError, "internal server error")
		}

		return
	}

	response.WriteJSON(w, http.StatusOK, tokenResponse{
		AccessToken:  tokens.AccessToken,
		RefreshToken: tokens.RefreshToken,
	})
}

func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
	var request refreshRequest

	if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
		response.WriteError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	err := h.authService.Logout(r.Context(), request.RefreshToken)
	if err != nil {
		switch {
		case errors.Is(err, service.ErrValidation):
			response.WriteError(w, http.StatusBadRequest, "invalid logout payload")
		case errors.Is(err, service.ErrInvalidRefreshToken):
			response.WriteError(w, http.StatusUnauthorized, "invalid refresh token")
		default:
			response.WriteError(w, http.StatusInternalServerError, "internal server error")
		}

		return
	}

	w.WriteHeader(http.StatusNoContent)
}
