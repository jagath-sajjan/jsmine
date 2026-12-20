# syntax=docker/dockerfile:1

FROM golang:1.22-alpine AS builder
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

ARG VERSION=dev
ARG COMMIT=none
ARG DATE=unknown

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath \
    -ldflags "-s -w -X main.version=${VERSION} -X main.commit=${COMMIT} -X main.date=${DATE}" \
    -o /out/jsmine ./cmd/jsmine

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/jsmine /usr/local/bin/jsmine
WORKDIR /data
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/jsmine"]
