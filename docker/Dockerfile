FROM golang:1.26.12-alpine AS builder

WORKDIR /src

RUN apk add --no-cache git

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/directory ./cmd/directory

FROM alpine:3.25.0

RUN apk add --no-cache ca-certificates && \
    addgroup -g 1000 directory && adduser -u 1000 -G directory -s /bin/sh -D directory && \
    mkdir -p /data/keys && chown -R directory:directory /data

COPY --from=builder /out/directory /usr/local/bin/directory

USER directory
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/directory"]
