.PHONY: fmt test race vet build check release clean

BINARY := build/stufy

fmt:
	@test -z "$(shell gofmt -l .)"

build:
	mkdir -p build
	go build -trimpath -o $(BINARY) .

test:
	go test -count=1 ./...

race:
	go test -race -count=1 ./...

vet:
	go vet ./...

check: fmt test race vet build

release:
	mkdir -p dist
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/stufy-linux-amd64 .
	GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o dist/stufy-linux-arm64 .

clean:
	rm -rf build dist artifacts
