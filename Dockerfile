FROM golang:1.26-alpine AS build

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 go build -ldflags="-s -w" -o /pbin ./cmd/pbin
RUN go vet ./...
RUN go test ./... -v

# Runtime: scratch + ca-certs (for any outbound TLS if needed)
FROM alpine:3.23

RUN apk add --no-cache ca-certificates tzdata mailcap && \
    adduser -D -u 1000 pbin

COPY --from=build /pbin /usr/local/bin/pbin

RUN mkdir -p /data/uploads && chmod 0700 /data /data/uploads && chown -R pbin:pbin /data

USER pbin
VOLUME ["/data"]
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/pbin"]
CMD ["/config/config.yaml"]
