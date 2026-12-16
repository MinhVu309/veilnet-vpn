# Chỉ lấy tag phát hành v*, không lấy tag protocol-v1.0 làm version.
VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null || echo 0.0.0-dev)
LDFLAGS := -X github.com/MinhVu309/veilnet-vpn/internal/config.Version=$(VERSION)

.PHONY: web build gui test lint fmt cover vuln ci run-server e2e release-local clean

.PHONY: web build test lint fmt cover vuln ci run-server e2e release-local clean

# Build giao diện Web Admin và chép vào internal/admin/webui để go:embed đóng gói.

web:
	cd web/admin && npm ci && npm run build
	rm -rf internal/admin/webui && cp -r web/admin/dist internal/admin/webui

build:
	go build -ldflags "$(LDFLAGS)" -o bin/ ./cmd/veilnet-server ./cmd/veilnet

# GUI Wails (VH-10): cần libwebkit2gtk-4.1-dev và Node, xem cmd/veilnet-gui/README.md


gui:
	cd cmd/veilnet-gui/frontend && npm ci && npm run build
	cd cmd/veilnet-gui && go build -tags desktop,production,webkit2_41 -ldflags "-s -w $(LDFLAGS)" -o ../../bin/veilnet-gui .
test:
	go test -race -cover ./...

lint:
	gofmt -l . | (! grep .) || (echo "Chạy: make fmt" && exit 1)
	go vet ./...
	golangci-lint run ./...

fmt:
	gofmt -w .

# Coverage theo package + tổng (giống job test của CI)
cover:
	go test -race -covermode=atomic -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out | tail -1

# Quét lỗ hổng thư viện (giống workflow security)
vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

# Chạy cục bộ các bước chính của CI trước khi mở PR
ci: lint test build

run-server: build
	sudo ./bin/veilnet-server -c server.yaml

# E2E trên lab netns (VU-12, test/e2e). Cần Linux + root để dựng netns và TUN:
#   sudo env "PATH=$PATH" make e2e
# Không phải root hoặc không phải Linux thì test tự skip (không fail).
# VEILNET_E2E_BIN=<thư mục> dùng binary có sẵn thay vì build lại.
e2e:
	go test -tags e2e -count=1 -v ./test/e2e/...

# Build thử bộ binary phát hành vào dist/ (VU-13), giống release.yml nhưng không nén.
# Không tạo tag/release. Windows: chỉ client (server cần TUN Linux).
#   make release-local                 # VERSION = git describe
#   make release-local VERSION=v1.0.0  # ép version khi build thử
DIST := dist
RELEASE_LDFLAGS := -s -w $(LDFLAGS)
SHA256 := $(shell command -v sha256sum >/dev/null 2>&1 && echo sha256sum || echo shasum -a 256)

release-local:
	rm -rf $(DIST) && mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(RELEASE_LDFLAGS)" -o $(DIST)/veilnet-server-linux-amd64 ./cmd/veilnet-server
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(RELEASE_LDFLAGS)" -o $(DIST)/veilnet-linux-amd64 ./cmd/veilnet
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(RELEASE_LDFLAGS)" -o $(DIST)/veilnet-windows-amd64.exe ./cmd/veilnet
	cd $(DIST) && $(SHA256) veilnet-* > SHA256SUMS
	@echo "Version: $(VERSION)"
	@ls -l $(DIST)

clean:
	rm -rf bin/ $(DIST)/
