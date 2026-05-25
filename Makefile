.PHONY: build test proto clean

build:
	cd probe-engine && go build -o ../build/probe-engine ./cmd/server

test:
	cd probe-engine && go test ./...

proto:
	export PATH="$$PATH:$$(go env GOPATH)/bin" && \
	cd probe-engine && \
	protoc --go_out=. --go_opt=paths=source_relative \
	       --go-grpc_out=. --go-grpc_opt=paths=source_relative \
	       proto/diagnostic.proto

clean:
	rm -rf build/
