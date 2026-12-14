FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /lanwatch ./cmd/lanwatch
RUN mkdir /data

FROM scratch
COPY --from=build /lanwatch /lanwatch
COPY --from=build /data /data
VOLUME /data
ENTRYPOINT ["/lanwatch", "-db", "/data/lanwatch.db"]
