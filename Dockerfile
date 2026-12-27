FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
ARG TARGETOS TARGETARCH VERSION=
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download && go mod verify
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /tameng ./cmd/tameng && mkdir /data

FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /tameng /tameng
COPY --from=build --chown=65532:65532 /data /data
USER 65532:65532
WORKDIR /
# Publish 9797 on a private address only: it is the dashboard.
ENV TAMENG_LISTEN=0.0.0.0:8080 TAMENG_ADMIN=0.0.0.0:9797 TAMENG_ADMIN_EXPOSE=yes TAMENG_DATA_DIR=/data TAMENG_LOG=json
EXPOSE 8080 9797
VOLUME /data
# For the gateway. The server has its own: tameng server health
HEALTHCHECK --interval=15s --timeout=4s --start-period=5s CMD ["/tameng", "health", "-config", "/etc/tameng/tameng.json"]
ENTRYPOINT ["/tameng"]
CMD ["serve", "-config", "/etc/tameng/tameng.json"]
