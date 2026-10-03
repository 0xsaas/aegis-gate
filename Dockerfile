# =============================================================================
# Project Aegis-Gate — Gateway Appliance Builder
# =============================================================================

FROM golang:1.22-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Statically compile the Go binary for the Alpine environment
RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-w -s" -o aegis-gate main.go

FROM alpine:latest

WORKDIR /app

# Required for the docker-compose HEALTHCHECK probe
# (curl -f http://localhost:8443/health) — without this the container
# never reports "healthy" and dependent services deadlock at startup.
RUN apk add --no-cache curl

# Copy the compiled binary and the DPI rules definition
COPY --from=builder /app/aegis-gate .
COPY rules.json .

# Expose the defined L7 proxy port
EXPOSE 8443

CMD ["./aegis-gate"]
