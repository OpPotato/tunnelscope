import Foundation
import GRPCCore
import GRPCNIOTransportHTTP2

struct DiagnosticClient {
    let socketPath: String

    func health() async throws -> Bool {
        try await withGRPCClient(
            transport: .http2NIOPosix(
                target: .unixDomainSocket(path: socketPath),
                transportSecurity: .plaintext
            )
        ) { client in
            let diagnostic = Diagnostic_DiagnosticService.Client(wrapping: client)
            let response = try await diagnostic.health(Diagnostic_HealthRequest())
            return response.healthy
        }
    }

    func startScan(config: Diagnostic_ScanConfig) -> AsyncThrowingStream<Diagnostic_ScanEvent, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    try await withGRPCClient(
                        transport: .http2NIOPosix(
                            target: .unixDomainSocket(path: socketPath),
                            transportSecurity: .plaintext
                        )
                    ) { client in
                        let diagnostic = Diagnostic_DiagnosticService.Client(wrapping: client)
                        try await diagnostic.startScan(config) { response in
                            for try await event in response.messages {
                                continuation.yield(event)
                                if event.isTerminalScanEvent {
                                    break
                                }
                            }
                        }
                    }
                    continuation.finish()
                } catch is CancellationError {
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }

            continuation.onTermination = { @Sendable _ in
                task.cancel()
            }
        }
    }
}

private extension Diagnostic_ScanEvent {
    var isTerminalScanEvent: Bool {
        eventType == "scan_completed" || eventType == "scan_cancelled"
    }
}
