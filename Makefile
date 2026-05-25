.PHONY: build test proto clean

build:
	cd probe-engine && go build -o ../build/probe-engine ./cmd/server

test:
	cd probe-engine && go test ./...

proto:
	cd probe-engine/proto && protoc --go_out=. --go-grpc_out=. diagnostic.proto

clean:
	rm -rf build/
