FROM golang:1 AS builder
WORKDIR /app
COPY . .
ARG BUILD
RUN go run ./cmd/build -out /dist -build "$BUILD"
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /jwksetcom ./cmd/server

FROM scratch
COPY --from=builder /jwksetcom /jwksetcom
COPY --from=builder /dist /dist
USER 10001
CMD ["/jwksetcom", "-dir", "/dist"]
