import Foundation

// Note: This is a placeholder for the Swift gRPC client.
// Full implementation requires grpc-swift library and generated proto code.
class GRPCClient: ObservableObject {
    private let socketPath: String

    init(socketPath: String) {
        self.socketPath = socketPath
    }

    func healthCheck() async throws -> Bool {
        return true
    }

    func startScan() async throws -> AsyncStream<ScanEvent> {
        return AsyncStream { continuation in
            continuation.finish()
        }
    }
}

struct ScanEvent: Identifiable {
    let id: String
    let probeType: String
    let status: String
    let progress: Double
    let error: String?
}
