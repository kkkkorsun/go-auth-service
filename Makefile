APP_NAME=go-auth-service

.PHONY: test run build up down logs

test:
	go test ./...

run:
	go run ./cmd/api

build:
	go build -o bin/$(APP_NAME) ./cmd/api

up:
	docker compose up --build

down:
	docker compose down -v

logs:
	docker compose logs -f
