# Makefile for building ctf_serve for multiple platforms

GOFLAGS_BUILD = -trimpath -ldflags "-s -w"
export CGO_ENABLED = 0
PKG = ./cmd/ctf_serve

.PHONY: test all linux macos windows loot clean help frontend fuzz sizecheck release repro

test:
	go vet ./... && go test -race ./...

# Rebuild the committed web/assets from frontend/ (needs Node 22+).
frontend:
	cd frontend && npm ci --ignore-scripts && npm run lint && npm run build

fuzz:
	go test ./internal/server -run '^$$' -fuzz '^FuzzResolve$$' -fuzztime 30s
	go test ./internal/server -run '^$$' -fuzz '^FuzzRequestPath$$' -fuzztime 30s
	go test ./internal/access -run '^$$' -fuzz '^FuzzVerify$$' -fuzztime 30s

# Build both Linux variants and enforce the 15 MB cap.
sizecheck:
	mkdir -p bin
	GOOS=linux GOARCH=amd64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_linux_amd64 $(PKG)
	GOOS=linux GOARCH=amd64 go build -tags loot $(GOFLAGS_BUILD) -o bin/ctf_serve_loot_linux_amd64 $(PKG)
	scripts/sizecheck.sh 15000000 bin/ctf_serve_linux_amd64 bin/ctf_serve_loot_linux_amd64
	scripts/noloot.sh bin/ctf_serve_linux_amd64

# Reproducible build of every release target into dist/ (same script CI uses).
release:
	scripts/build-release.sh $${VERSION:-dev} dist

# Prove two checkouts at different paths build identical binaries (needs a clean git tree).
repro:
	scripts/repro-check.sh

all: linux macos windows

linux:
	@echo "Building Linux binary..."
	GOOS=linux GOARCH=amd64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_linux_amd64 $(PKG)

macos:
	@echo "Building macOS binaries (Intel and ARM)..."
	GOOS=darwin GOARCH=amd64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_macos_amd64 $(PKG)
	GOOS=darwin GOARCH=arm64 go build $(GOFLAGS_BUILD) -o bin/ctf_serve_macos_arm64 $(PKG)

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
	@echo "  make loot             Build the upload (loot) binary for this machine"
	@echo "  make windows          Build the Windows binary"
	@echo "  make frontend         Rebuild the embedded CSS/JS from frontend/ (Node 22+)"
	@echo "  make sizecheck        Build Linux binaries and enforce the 15 MB cap"
	@echo "  make fuzz             Run the path/range fuzzers for 30s each"
	@echo "  make release          Reproducible build of all targets into dist/"
	@echo "  make repro            Check the build is reproducible"
	@echo "  make all              Build all binaries (Linux, macOS, Windows)"
	@echo "  make clean            Clean up built binaries"