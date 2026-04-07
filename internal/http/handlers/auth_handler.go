package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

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

type userResponse struct {
	ID        int64  `json:"id"`
	Email     string `json:"email"`
	Name      string `json:"name"`
	CreatedAt string `json:"createdAt"`
}

type registerResponse struct {
	User userResponse `json:"user"`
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
