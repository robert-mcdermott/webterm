BINARY  := webterm
VERSION ?= dev
LDFLAGS := -s -w -X main.version=$(VERSION)
GO_BUILD_FLAGS ?= -trimpath

.PHONY: build test vet clean release darwin-arm64 linux-amd64 linux-arm64

build:
	CGO_ENABLED=0 go build $(GO_BUILD_FLAGS) -ldflags "$(LDFLAGS)" -o $(BINARY) .

test:
	go test -race ./...

vet:
	go vet ./...

release: darwin-arm64 linux-amd64 linux-arm64

darwin-arm64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build $(GO_BUILD_FLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-darwin-arm64 .

linux-amd64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GO_BUILD_FLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-amd64 .

linux-arm64:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build $(GO_BUILD_FLAGS) -ldflags "$(LDFLAGS)" -o dist/$(BINARY)-linux-arm64 .

clean:
	rm -f $(BINARY)
	rm -rf dist