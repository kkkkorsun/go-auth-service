# Go Auth Service

Небольшой сервис авторизации на Go.

В нем реализованы:

- регистрация
- логин
- `access token` на JWT
- `refresh token`
- logout
- `GET /me`
- PostgreSQL
- Docker для локального запуска

## Endpoints

- `POST /auth/register`
- `POST /auth/login`
- `POST /auth/refresh`
- `POST /auth/logout`
- `GET /me`

## Local run

```bash
make up
```

```bash
cp .env.example .env
go run ./cmd/api
```

## Test

```bash
make test
```
