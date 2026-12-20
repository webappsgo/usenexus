FROM casjaysdev/go:latest AS builder

ARG TARGETARCH
ARG VERSION=devel
ARG BUILD_EPOCH=0
ARG COMMIT_ID=N/A
ARG OFFICIAL_SITE=

WORKDIR /app
RUN apk add --no-cache bash git
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}'" -o /out/usenexus ./src && \
    CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -trimpath -ldflags "-s -w -X 'main.Version=${VERSION}'" -o /out/usenexus-cli ./src/client

FROM alpine:latest

ARG VERSION=devel
ARG BUILD_DATE
ARG BUILD_EPOCH=0
ARG COMMIT_ID=N/A

RUN apk upgrade --no-cache && \
    apk add --no-cache bash ca-certificates curl i2pd tini tor tzdata

COPY --from=builder /out/usenexus /usr/local/bin/usenexus
COPY --from=builder /out/usenexus-cli /usr/local/bin/usenexus-cli
COPY docker/rootfs/ /
COPY docker/Dockerfile /root/Dockerfile
RUN chmod 0755 /usr/local/bin/entrypoint.sh

ENV CONFIG_DIR=/config/usenexus
ENV DATA_DIR=/data/usenexus
ENV DATABASE_DIR=/data/db/sqlite
ENV LOG_DIR=/data/log/usenexus
ENV BACKUP_DIR=/data/backups/usenexus

EXPOSE 80 119 563 25 465 587
STOPSIGNAL SIGRTMIN+3
ENTRYPOINT ["tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh"]
