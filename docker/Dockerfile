FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine AS builder
ARG TARGETARCH

WORKDIR /src

RUN apk add --no-cache git

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH:-amd64} go build -trimpath -ldflags="-s -w" -o /out/directory ./cmd/directory

FROM alpine:3.24.4

RUN apk add --no-cache ca-certificates && \
    addgroup -g 1000 directory && adduser -u 1000 -G directory -s /bin/sh -D directory && \
    mkdir -p /data/keys && chown -R directory:directory /data

COPY --from=builder /out/directory /usr/local/bin/directory

USER directory
EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/directory"]
