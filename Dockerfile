# Builds Lift's image from source, dashboard included:
#   docker build -t lift .
# Releases build the image from GoReleaser's binaries instead
# (release.Dockerfile), on the same base.

FROM --platform=$BUILDPLATFORM node:24-alpine AS ui
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
# Vite writes the UI to ../internal/server/ui/dist.
RUN mkdir -p ../internal/server/ui/dist && npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
ARG VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=ui /src/internal/server/ui/dist/ internal/server/ui/dist/
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/leeclarkuk/Lift/internal/version.Version=$VERSION" \
    -o /out/lift ./cmd/lift

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/lift /lift
USER 65532:65532
EXPOSE 8080 9090
ENTRYPOINT ["/lift"]
CMD ["serve", "--in-cluster", "--listen", ":8080", "--auth", "kubernetes", "--watch", "--metrics-listen", ":9090"]
