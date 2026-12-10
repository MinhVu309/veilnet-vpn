# Chỉ lấy tag phát hành v*, không lấy tag protocol-v1.0 làm version.
VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --always --dirty 2>/dev/null || echo 0.0.0-dev)
LDFLAGS := -X github.com/MinhVu309/veilnet-vpn/internal/config.Version=$(VERSION)

.PHONY: build test lint fmt cover vuln ci run-server e2e clean

build:
	go build -ldflags "$(LDFLAGS)" -o bin/ ./cmd/veilnet-server ./cmd/veilnet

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

clean:
	rm -rf bin/
