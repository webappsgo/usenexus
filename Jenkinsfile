pipeline {
    agent none

    triggers {
        // Devel build at 3am UTC (matches GitHub Actions devel.yml)
        // Devel image rebuild at 4am UTC (matches docker.yml build-devel job schedule)
        cron('0 3 * * *\n0 4 * * *')
    }

    environment {

        // =========================================================================
        // GIT PROVIDER CONFIGURATION
        // Uncomment ONE block below based on your git hosting platform
        // =========================================================================

        // ----- GITHUB (default) -----
        GIT_FQDN = 'github.com'
        // Jenkins credentials ID
        GIT_TOKEN = credentials('github-token')

        // ----- GITEA / FORGEJO (self-hosted) -----
        // GIT_FQDN = 'git.example.com'  // Your Gitea/Forgejo domain
        // GIT_TOKEN = credentials('gitea-token')  // Jenkins credentials ID
        // REGISTRY = "${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}"

        // ----- GITLAB (gitlab.com or self-hosted) -----
        // GIT_FQDN = 'gitlab.com'  // or your self-hosted GitLab domain
        // GIT_TOKEN = credentials('gitlab-token')  // Jenkins credentials ID
        // REGISTRY = "registry.${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}"

        // ----- DOCKER HUB -----
        // GIT_FQDN = 'github.com'  // Git provider (separate from registry)
        // GIT_TOKEN = credentials('github-token')
        // REGISTRY = "docker.io/${PROJECT_ORG}/${INTERNAL_NAME}"

        // =========================================================================
    }

    stages {
        stage('Setup') {
            agent { label 'amd64' }
            steps {
                script {
                    // Resolve stable project identifiers from IDEA.md before any CI work runs.
                    def projectSpec = readFile('IDEA.md')
                    def projectValue = { String key ->
                        def match = projectSpec =~ (/(?m)^${key}:\s*([^\s#]+)/)
                        match.find() ? match.group(1) : ''
                    }
                    env.PROJECT_NAME = projectValue('project_name')
                    env.PROJECT_ORG = projectValue('project_org')
                    env.INTERNAL_NAME = projectValue('internal_name')
                    def maintainerName = projectValue('maintainer_name')
                    def maintainerEmail = projectValue('maintainer_email')
                    env.MAINTAINER = maintainerEmail ? "${maintainerName} <${maintainerEmail}>" : maintainerName
                    if (!env.PROJECT_NAME || !env.PROJECT_ORG || !env.INTERNAL_NAME || !env.MAINTAINER) {
                        error('IDEA.md must define project_name, project_org, internal_name, and maintainer_name')
                    }
                    env.PROJECT_TMP_DIR = "${env.TMPDIR ?: env.HOME + '/.local/tmp'}/${env.PROJECT_ORG}/${env.INTERNAL_NAME}"
                    env.BINDIR = "${env.PROJECT_TMP_DIR}/go/bin"
                    env.RELDIR = "${env.PROJECT_TMP_DIR}/go/release"
                    env.ARCHIVE_DIR = ".ci-tmp/${env.BUILD_TAG}/${env.PROJECT_ORG}/${env.INTERNAL_NAME}/release"
                    env.GO_CACHE = "${env.PROJECT_TMP_DIR}/go/mod"
                    env.GO_BUILD = "${env.PROJECT_TMP_DIR}/go/build"
                    env.REGISTRY = "ghcr.io/${env.PROJECT_ORG}/${env.INTERNAL_NAME}"
                    // Determine build type and version
                    if (env.TAG_NAME && env.TAG_NAME.endsWith('-beta')) {
                        // Beta identity comes from the pushed beta tag, not the build time
                        env.BUILD_TYPE = 'beta'
                        env.VERSION = env.TAG_NAME
                    } else if (env.TAG_NAME) {
                        // Release build (tag push) - matches release.yml
                        env.BUILD_TYPE = 'release'
                        env.VERSION = env.TAG_NAME.replaceFirst('^v', '')
                    } else if (env.BRANCH_NAME == 'main') {
                        // Devel build - matches devel.yml
                        // Devel identity is the commit, not a timestamp - the devel
                        // release is a single rolling release, not a versioned tag
                        env.BUILD_TYPE = 'devel'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else {
                        // Other branches - dev build
                        env.BUILD_TYPE = 'dev'
                        env.VERSION = sh(script: 'date -u +"%Y%m%d%H%M%S"', returnStdout: true).trim() + '-dev'
                    }
                    env.COMMIT_ID = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    env.BUILD_EPOCH = sh(script: 'date -u +%s', returnStdout: true).trim()
                    env.BUILD_DATE = sh(script: "date -u -d @${env.BUILD_EPOCH} +\"%Y-%m-%dT%H:%M:%SZ\"", returnStdout: true).trim()
                    // OFFICIAL_SITE (optional): site.txt wins; otherwise use Jenkins credentials or leave empty
                    // Never guess or assume - must be explicitly defined by user
                    env.OFFICIAL_SITE = sh(script: '[ -f site.txt ] && cat site.txt || echo "${OFFICIAL_SITE:-}"', returnStdout: true).trim()
                    env.LDFLAGS = "-s -w -X 'main.Version=${env.VERSION}' -X 'main.CommitID=${env.COMMIT_ID}' -X 'main.BuildEpoch=${env.BUILD_EPOCH}' -X 'main.OfficialSite=${env.OFFICIAL_SITE}'"
                    env.HAS_CLI = sh(script: '[ -d src/client ] && echo true || echo false', returnStdout: true).trim()
                    env.HAS_AGENT = sh(script: '[ -d src/agent ] && echo true || echo false', returnStdout: true).trim()
                }
                sh '''
                    for directory in "${BINDIR}" "${RELDIR}"; do
                        if [ -d "$directory" ]; then rm -r -- "$directory"; fi
                    done
                    mkdir -p "${BINDIR}" "${RELDIR}" "${GO_CACHE}" "${GO_BUILD}" "${PROJECT_TMP_DIR}/runs"
                '''
                sh '''
                    docker run --rm \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app \
                        -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                        -w /app \
                        -e PROJECT_TMP_DIR=${PROJECT_TMP_DIR} \
                        -e INTERNAL_NAME=${INTERNAL_NAME} \
                        casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                        sh -c 'set -eu; RUN_DIR=$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX"); trap '\''rm -r -- "$RUN_DIR"'\'' EXIT; mkdir -p "$RUN_DIR/generated-api"; go run ./src/swagger/cmd/generate -output "$RUN_DIR/generated-api/openapi.json"; cmp src/swagger/openapi.json "$RUN_DIR/generated-api/openapi.json"; go run ./src/graphql/cmd/generate -output "$RUN_DIR/generated-api/schema.graphql"; cmp src/graphql/schema.graphql "$RUN_DIR/generated-api/schema.graphql"'
                '''
                echo "Build type: ${BUILD_TYPE}, Version: ${VERSION}"
            }
        }

        stage('Build Server') {
            parallel {
                // Linux
                stage('Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-linux-amd64 ./src
                        '''
                    }
                }
                stage('Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-linux-arm64 ./src
                        '''
                    }
                }
                // Darwin (macOS)
                stage('Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-darwin-amd64 ./src
                        '''
                    }
                }
                stage('Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-darwin-arm64 ./src
                        '''
                    }
                }
                // Windows
                stage('Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-windows-amd64.exe ./src
                        '''
                    }
                }
                stage('Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-windows-arm64.exe ./src
                        '''
                    }
                }
                // FreeBSD
                stage('FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-freebsd-amd64 ./src
                        '''
                    }
                }
                stage('FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-freebsd-arm64 ./src
                        '''
                    }
                }
            }
        }

        // CLI builds - only if src/client/ exists (matches GitHub Actions)
        stage('Build CLI') {
            when {
                expression { env.HAS_CLI == 'true' }
            }
            parallel {
                stage('CLI Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-linux-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-linux-arm64 ./src/client
                        '''
                    }
                }
                stage('CLI Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-darwin-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-darwin-arm64 ./src/client
                        '''
                    }
                }
                stage('CLI Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-windows-amd64.exe ./src/client
                        '''
                    }
                }
                stage('CLI Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-windows-arm64.exe ./src/client
                        '''
                    }
                }
                stage('CLI FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-freebsd-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-freebsd-arm64 ./src/client
                        '''
                    }
                }
            }
        }

        // Agent builds - only if src/agent/ exists (matches GitHub Actions)
        stage('Build GUI CLI') {
            when { expression { fileExists('src/client/gui') } }
            agent { label 'amd64' }
            steps {
                sh '''
                    docker run --rm \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app \
                        -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                        -w /app \
                        -e CGO_ENABLED=0 \
                        casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                        sh -eu -c 'for target in linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64 windows/arm64; do OS=${target%/*}; ARCH=${target#*/}; EXT=""; if [ "$OS" = windows ]; then EXT=.exe; fi; GOOS=$OS GOARCH=$ARCH go build -buildvcs=false -trimpath -tags gui -ldflags "${LDFLAGS}" -o "${BINDIR}/${PROJECT_NAME}-cli-gui-${OS}-${ARCH}${EXT}" ./src/client; done'
                '''
            }
        }

        stage('Build Agent') {
            when {
                expression { env.HAS_AGENT == 'true' }
            }
            parallel {
                stage('Agent Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-linux-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-linux-arm64 ./src/agent
                        '''
                    }
                }
                stage('Agent Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-darwin-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-darwin-arm64 ./src/agent
                        '''
                    }
                }
                stage('Agent Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-windows-amd64.exe ./src/agent
                        '''
                    }
                }
                stage('Agent Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-windows-arm64.exe ./src/agent
                        '''
                    }
                }
                stage('Agent FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-freebsd-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-freebsd-arm64 ./src/agent
                        '''
                    }
                }
            }
        }

        stage('Test') {
            agent { label 'amd64' }
            steps {
                sh '''
                    docker run --rm \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app \
                        -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                        -v ${GO_BUILD}:/usr/local/share/go/cache \
                        -w /app \
                        -e PROJECT_TMP_DIR="${PROJECT_TMP_DIR}" \
                        -e PROJECT_ORG="${PROJECT_ORG}" \
                        -e PROJECT_NAME="${PROJECT_NAME}" \
                        -e INTERNAL_NAME="${INTERNAL_NAME}" \
                        casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                        sh -s <<'COVERAGE'
                    set -eu
                    RUN_DIR=$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX")
                    trap 'rm -r -- "$RUN_DIR"' EXIT
                    mkdir -p "$RUN_DIR/generated-api" "$RUN_DIR/data"
                    go run ./src/swagger/cmd/generate -output "$RUN_DIR/generated-api/openapi.json"
                    cmp src/swagger/openapi.json "$RUN_DIR/generated-api/openapi.json"
                    go run ./src/graphql/cmd/generate -output "$RUN_DIR/generated-api/schema.graphql"
                    cmp src/graphql/schema.graphql "$RUN_DIR/generated-api/schema.graphql"
                    if ls tests/*.sh >/dev/null 2>&1; then
                        shellcheck tests/*.sh
                        shfmt -d -i 2 -ci tests/*.sh
                    fi
                    go vet ./...
                    staticcheck ./...
                    govulncheck ./...
                    for arch in amd64 arm64; do
                        GOOS=windows GOARCH=$arch go test -c -o "$RUN_DIR/runtime-windows-$arch.test.exe" ./src/runtime
                    done
                    mkdir -p "$RUN_DIR/data"
                    TMPDIR="$RUN_DIR" go test -p 1 -v -cover -coverpkg=./... ./... -args -test.gocoverdir="$RUN_DIR/data"
                    go tool covdata textfmt -i="$RUN_DIR/data" -o="$RUN_DIR/coverage.out"
                    COVERAGE=$(go tool cover -func="$RUN_DIR/coverage.out" | awk '/^total:/ {gsub(/%/, "", $3); print $3}')
                    if ! awk -v coverage="$COVERAGE" 'BEGIN { exit !(coverage >= 60) }'; then
                        echo "ERROR: coverage ${COVERAGE:-unavailable}% is below the 60% threshold" >&2
                        exit 1
                    fi
                    echo "Coverage: $COVERAGE% (>= 60% required)"
                    COVERAGE
                '''
            }
        }

        // Security - matches the ci.yml security jobs (secret scan, workflow policy, vulnerability scan, image scan)
        stage('Security') {
            parallel {
                stage('Secret scan') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm -v ${WORKSPACE}:/repo -w /repo trufflesecurity/trufflehog:latest@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452 \
                                git file://. --results=verified --exclude-paths=.github/trufflehog-exclude.txt --fail
                        '''
                    }
                }
                stage('Workflow policy') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            bad=$(grep -RnE '^[[:space:]]*uses:' .github/ .gitea/ .forgejo/ 2>/dev/null | grep -vE '@[0-9a-f]{40}([[:space:]]|$)' || true)
                            if [ -n "$bad" ]; then echo "unpinned actions found:"; echo "$bad"; exit 1; fi
                        '''
                    }
                }
                stage('Vulnerability scan') {
                    when { expression { fileExists('go.sum') } }
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker run --rm \
                                -v ${WORKSPACE}:/app \
                                -v ${GO_CACHE}:/usr/local/share/go/pkg/mod \
                                -v ${GO_BUILD}:/usr/local/share/go/cache \
                                -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                                -w /app \
                                casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                                govulncheck ./...
                        '''
                    }
                }
                stage('Image scan') {
                    when { expression { fileExists('docker/Dockerfile') } }
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            docker build -t local/scan-target:ci -f docker/Dockerfile .
                            docker run --rm --entrypoint sh local/scan-target:ci -c 'for c in bash curl tor i2pd tini; do command -v "$c" || exit 1; done'
                            name="image-contract-$$"
                            timeout=180
                            docker run -d --name "$name" local/scan-target:ci >/dev/null
                            trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
                            status=""
                            elapsed=0
                            while [ "$elapsed" -le "$timeout" ]; do
                                health="$(docker exec "$name" curl -qfsS --max-time 5 -H 'Accept: application/json' http://127.0.0.1/api/v1/server/healthz 2>/dev/null || true)"
                                status="$(printf '%s' "$health" | sed -n 's/.*"tor":{[^}]*"status":"\([^"]*\)".*/\1/p')"
                                case "$status" in
                                    healthy) echo 'PASS: Tor health status is healthy'; break ;;
                                    starting|unavailable|"") ;;
                                    *) echo "ERROR: Unexpected Tor health status: $status" >&2; exit 1 ;;
                                esac
                                sleep 1
                                elapsed=$((elapsed + 1))
                            done
                            if [ "$status" != healthy ]; then
                                if [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then echo "ERROR: Tor did not become healthy within ${timeout}s (status: ${status:-unavailable})" >&2; exit 1; fi
                                case "$status" in starting|unavailable) if docker exec "$name" curl -qfsS --max-time 5 -o /dev/null https://check.torproject.org/ 2>/dev/null; then echo 'ERROR: Tor failed to become healthy although outbound networking is available' >&2; exit 1; fi; echo 'SKIP: no outbound network' >&2 ;; *) echo 'ERROR: Image health endpoint did not report a valid Tor status' >&2; exit 1 ;; esac
                            fi
                            docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.70.0@sha256:be1190afcb28352bfddc4ddeb71470835d16462af68d310f9f4bca710961a41e \
                                image --exit-code 1 --severity CRITICAL,HIGH local/scan-target:ci
                        '''
                    }
                    post {
                        always {
                            sh 'docker rmi local/scan-target:ci || true'
                        }
                    }
                }
            }
        }

        // Stable Release - matches release.yml (tag push only)
        stage('Release: Stable') {
            agent { label 'amd64' }
            when {
                expression { env.BUILD_TYPE == 'release' }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' --exclude='binaries' --exclude='releases' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    docker run --rm \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app \
                    -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -w /app \
                        casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    FILES="$(ls)"
                    sha256sum $FILES > sha256.txt
                    sha512sum $FILES > sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
            }
        }

        // Beta Release - matches beta.yml (beta branch only)
        stage('Release: Beta') {
            agent { label 'amd64' }
            when {
                expression { env.BUILD_TYPE == 'beta' }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' --exclude='binaries' --exclude='releases' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    docker run --rm \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app \
                    -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -w /app \
                        casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    FILES="$(ls)"
                    sha256sum $FILES > sha256.txt
                    sha512sum $FILES > sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
            }
        }

        // Devel Release - matches devel.yml (main + scheduled)
        stage('Release: Devel') {
            agent { label 'amd64' }
            when {
                expression { env.BUILD_TYPE == 'devel' }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' --exclude='binaries' --exclude='releases' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    docker run --rm \
                        --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                        -v ${WORKSPACE}:/app \
                    -v ${PROJECT_TMP_DIR}:${PROJECT_TMP_DIR} \
                        -w /app \
                        casjaysdev/go:latest@sha256:0db19a251249c5aca053d4c25a7b832cdc66422bdb10067a8b072f15a785330a \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    FILES="$(ls)"
                    sha256sum $FILES > sha256.txt
                    sha512sum $FILES > sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
            }
        }

        // Docker - matches docker.yml (ALL branches and tags)
        stage('Docker') {
            agent { label 'amd64' }
            steps {
                script {
                    def tags = "-t ${REGISTRY}:${COMMIT_ID}"

                    if (env.BUILD_TYPE == 'release') {
                        // Release tag - version, latest, YYMM
                        def yymm = new Date().format('yyMM')
                        tags += " -t ${REGISTRY}:${VERSION}"
                        tags += " -t ${REGISTRY}:latest"
                        tags += " -t ${REGISTRY}:${yymm}"
                    } else if (env.BUILD_TYPE == 'beta') {
                        // Beta branch - beta
                        tags += " -t ${REGISTRY}:beta"
                    }
                    // All other branches - the commit ID only (no :devel tag — see Docker Devel stage)

                    // Login to container registry
                    // Works with: ghcr.io, registry.gitlab.com, gitea/forgejo, docker.io
                    sh """
                        echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                    """

                    // Build multi-arch with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        docker buildx build \
                            -f docker/Dockerfile \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="${VERSION}" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "maintainer=${MAINTAINER}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.schema-version=${VERSION}" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "org.opencontainers.image.version=${VERSION}" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:maintainer=${MAINTAINER}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.schema-version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:org.opencontainers.image.version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            ${tags} \
                            --push \
                            .
                    """
                    sh """
                        docker pull ${REGISTRY}:${COMMIT_ID}
                        docker run --rm --entrypoint sh ${REGISTRY}:${COMMIT_ID} -c 'for c in bash curl tor i2pd tini; do command -v "\$c" || exit 1; done'
                    """
                    withEnv(["IMAGE=${REGISTRY}:${COMMIT_ID}"]) {
                        sh '''
                            set -eu
                            name="image-contract-$$"
                            timeout=180
                            docker run -d --name "$name" "$IMAGE" >/dev/null
                            trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
                            status=""
                            elapsed=0
                            while [ "$elapsed" -le "$timeout" ]; do
                                health="$(docker exec "$name" curl -qfsS --max-time 5 -H 'Accept: application/json' http://127.0.0.1/api/v1/server/healthz 2>/dev/null || true)"
                                status="$(printf '%s' "$health" | sed -n 's/.*"tor":{[^}]*"status":"\([^"]*\)".*/\1/p')"
                                case "$status" in
                                    healthy) echo 'PASS: Tor health status is healthy'; break ;;
                                    starting|unavailable|"") ;;
                                    *) echo "ERROR: Unexpected Tor health status: $status" >&2; exit 1 ;;
                                esac
                                sleep 1
                                elapsed=$((elapsed + 1))
                            done
                            if [ "$status" != healthy ]; then
                                if [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then echo "ERROR: Tor did not become healthy within ${timeout}s (status: ${status:-unavailable})" >&2; exit 1; fi
                                case "$status" in starting|unavailable) if docker exec "$name" curl -qfsS --max-time 5 -o /dev/null https://check.torproject.org/ 2>/dev/null; then echo 'ERROR: Tor failed to become healthy although outbound networking is available' >&2; exit 1; fi; echo 'SKIP: no outbound network' >&2 ;; *) echo 'ERROR: Image health endpoint did not report a valid Tor status' >&2; exit 1 ;; esac
                            fi
                        '''
                    }
                }
            }
        }

        // Docker All-in-One - matches docker.yml build-aio (ALL branches and tags)
        // AIO uses same repo with -aio tag suffix: the repository with a versioned -aio tag
        stage('Docker AIO') {
            agent { label 'amd64' }
            when {
                expression { fileExists('docker/Dockerfile.aio') }
            }
            steps {
                script {
                    def tags = "-t ${REGISTRY}:${COMMIT_ID}-aio"

                    if (env.BUILD_TYPE == 'release') {
                        // Release tag - version, latest, YYMM
                        def yymm = new Date().format('yyMM')
                        tags += " -t ${REGISTRY}:${VERSION}-aio"
                        tags += " -t ${REGISTRY}:latest-aio"
                        tags += " -t ${REGISTRY}:${yymm}-aio"
                    } else if (env.BUILD_TYPE == 'beta') {
                        // Beta branch - beta-aio
                        tags += " -t ${REGISTRY}:beta-aio"
                    }
                    // All other branches - the commit ID-aio only (no :devel-aio tag — Dockerfile.dev.aio does not exist)

                    // Login to container registry
                    sh """
                        echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                    """

                    // Build multi-arch all-in-one with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        docker buildx build \
                            -f docker/Dockerfile.aio \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="${VERSION}" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "maintainer=${MAINTAINER}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}-aio" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.schema-version=${VERSION}" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - all-in-one (debian + postgresql + valkey + tor)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "org.opencontainers.image.version=${VERSION}" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:maintainer=${MAINTAINER}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}-aio" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.schema-version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - all-in-one (debian + postgresql + valkey + tor)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:org.opencontainers.image.version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            ${tags} \
                            --push \
                            .
                    """
                    sh """
                        docker pull ${REGISTRY}:${COMMIT_ID}-aio
                        docker run --rm --entrypoint sh ${REGISTRY}:${COMMIT_ID}-aio -c 'for c in bash curl tor i2pd tini; do command -v "\$c" || exit 1; done'
                    """
                    withEnv(["IMAGE=${REGISTRY}:${COMMIT_ID}-aio"]) {
                        sh '''
                            set -eu
                            name="image-contract-$$"
                            timeout=180
                            docker run -d --name "$name" "$IMAGE" >/dev/null
                            trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
                            status=""
                            elapsed=0
                            while [ "$elapsed" -le "$timeout" ]; do
                                health="$(docker exec "$name" curl -qfsS --max-time 5 -H 'Accept: application/json' http://127.0.0.1/api/v1/server/healthz 2>/dev/null || true)"
                                status="$(printf '%s' "$health" | sed -n 's/.*"tor":{[^}]*"status":"\([^"]*\)".*/\1/p')"
                                case "$status" in
                                    healthy) echo 'PASS: Tor health status is healthy'; break ;;
                                    starting|unavailable|"") ;;
                                    *) echo "ERROR: Unexpected Tor health status: $status" >&2; exit 1 ;;
                                esac
                                sleep 1
                                elapsed=$((elapsed + 1))
                            done
                            if [ "$status" != healthy ]; then
                                if [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then echo "ERROR: Tor did not become healthy within ${timeout}s (status: ${status:-unavailable})" >&2; exit 1; fi
                                case "$status" in starting|unavailable) if docker exec "$name" curl -qfsS --max-time 5 -o /dev/null https://check.torproject.org/ 2>/dev/null; then echo 'ERROR: Tor failed to become healthy although outbound networking is available' >&2; exit 1; fi; echo 'SKIP: no outbound network' >&2 ;; *) echo 'ERROR: Image health endpoint did not report a valid Tor status' >&2; exit 1 ;; esac
                            fi
                        '''
                    }
                }
            }
        }

        // Docker Devel - matches docker.yml build-devel job (main branch + daily 4am cron)
        // Dedicated stage, never folded into Docker/Docker AIO — no :devel-aio (Dockerfile.dev.aio does not exist)
        stage('Docker Devel') {
            agent { label 'amd64' }
            when {
                branch 'main'
            }
            steps {
                script {
                    // Login to container registry
                    sh """
                        echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                    """

                    // Build multi-arch devel image with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        docker buildx build \
                            -f docker/Dockerfile.dev \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="${COMMIT_ID}" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "maintainer=${MAINTAINER}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}-devel" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.schema-version=${COMMIT_ID}" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - development image (alpine, debug mode)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "org.opencontainers.image.version=${COMMIT_ID}" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --label "org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:maintainer=${MAINTAINER}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}-devel" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.schema-version=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - development image (alpine, debug mode)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:org.opencontainers.image.version=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}" \
                            -t ${REGISTRY}:devel \
                            --push \
                            .
                    """
                    sh """
                        docker pull ${REGISTRY}:devel
                        docker run --rm --entrypoint sh ${REGISTRY}:devel -c 'for c in bash curl tor i2pd tini; do command -v "\$c" || exit 1; done'
                    """
                    withEnv(["IMAGE=${REGISTRY}:devel"]) {
                        sh '''
                            set -eu
                            name="image-contract-$$"
                            timeout=180
                            docker run -d --name "$name" "$IMAGE" >/dev/null
                            trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
                            status=""
                            elapsed=0
                            while [ "$elapsed" -le "$timeout" ]; do
                                health="$(docker exec "$name" curl -qfsS --max-time 5 -H 'Accept: application/json' http://127.0.0.1/api/v1/server/healthz 2>/dev/null || true)"
                                status="$(printf '%s' "$health" | sed -n 's/.*"tor":{[^}]*"status":"\([^"]*\)".*/\1/p')"
                                case "$status" in
                                    healthy) echo 'PASS: Tor health status is healthy'; break ;;
                                    starting|unavailable|"") ;;
                                    *) echo "ERROR: Unexpected Tor health status: $status" >&2; exit 1 ;;
                                esac
                                sleep 1
                                elapsed=$((elapsed + 1))
                            done
                            if [ "$status" != healthy ]; then
                                if [ "${REQUIRE_OVERLAY:-0}" = 1 ]; then echo "ERROR: Tor did not become healthy within ${timeout}s (status: ${status:-unavailable})" >&2; exit 1; fi
                                case "$status" in starting|unavailable) if docker exec "$name" curl -qfsS --max-time 5 -o /dev/null https://check.torproject.org/ 2>/dev/null; then echo 'ERROR: Tor failed to become healthy although outbound networking is available' >&2; exit 1; fi; echo 'SKIP: no outbound network' >&2 ;; *) echo 'ERROR: Image health endpoint did not report a valid Tor status' >&2; exit 1 ;; esac
                            fi
                        '''
                    }
                }
            }
        }
    }

    post {
        always {
            cleanWs()
        }
    }
}
