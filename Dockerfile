FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /lanwatch ./cmd/lanwatch

FROM scratch
COPY --from=build /lanwatch /lanwatch
ENTRYPOINT ["/lanwatch"]
