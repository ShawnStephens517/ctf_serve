# Makefile for building ctf_serve for multiple platforms

GOFLAGS_BUILD = -trimpath -ldflags "-s -w"
export CGO_ENABLED = 0
PKG = ./cmd/ctf_serve

.PHONY: test all linux macos macos_universal windows clean

test:
	go vet ./... && go test -race ./...

all: linux macos macos_universal windows

linux:
	@echo "Building Linux binary..."
	GOOS=linux GOARCH=amd64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_linux_amd64 $(PKG)

macos:
	@echo "Building macOS binaries (Intel and ARM)..."
	GOOS=darwin GOARCH=amd64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_macos_amd64 $(PKG)
	GOOS=darwin GOARCH=arm64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_macos_arm64 $(PKG)

macos_universal: macos
	@echo "Creating macOS universal binary..."
	lipo -create -output bin/ctf_serve_macos_universal bin/ctf_serve_macos_amd64 bin/ctf_serve_macos_arm64

windows:
	@echo "Building Windows binary..."
	GOOS=windows GOARCH=amd64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_windows_amd64.exe $(PKG)

loot:
	@echo "Building host binary with upload (loot) support..."
	CGO_ENABLED=0 go build -tags loot -trimpath -ldflags "-s -w" -o bin/ctf_serve_loot ./cmd/ctf_serve

clean:
	@echo "Cleaning up..."
	rm -rf bin

help:
	@echo "Makefile for building ctf_serve for multiple platforms."
	@echo ""
	@echo "Usage:"
	@echo "  make linux            Build the Linux binary"
	@echo "  make macos            Build the macOS binaries (Intel and ARM)"
	@echo "  make macos_universal  Create a macOS universal binary"
	@echo "  make windows          Build the Windows binary"
	@echo "  make all              Build all binaries (Linux, macOS, Windows)"
	@echo "  make clean            Clean up built binaries"