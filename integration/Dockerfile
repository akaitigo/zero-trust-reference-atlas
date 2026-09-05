FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/ztcomponent ./cmd/ztcomponent
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/ztcomponent ./cmd/ztcomponent

FROM alpine:3.23.5
RUN addgroup -S ztlab && adduser -S -G ztlab ztlab
COPY --from=build /out/ztcomponent /ztcomponent
USER ztlab
EXPOSE 8080 8443
ENTRYPOINT ["/ztcomponent"]
