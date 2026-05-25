import Foundation

class ProbeEngineManager: ObservableObject {
    @Published var isEngineRunning = false
    @Published var engineError: String?

    private var process: Process?
    private let socketPath: String

    init() {
        socketPath = "/tmp/tunnelscope-probe.sock"
    }

    func startEngine() {
        guard let enginePath = Bundle.main.path(forResource: "probe-engine", ofType: nil) else {
            engineError = "Probe engine binary not found in bundle"
            return
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: enginePath)
        process.arguments = []
        process.environment = ["TUNNELSCOPE_SOCKET": socketPath]

        try? FileManager.default.removeItem(atPath: socketPath)

        do {
            try process.run()
            self.process = process
            isEngineRunning = true
        } catch {
            engineError = "Failed to start probe engine: \(error.localizedDescription)"
        }
    }

    func stopEngine() {
        process?.terminate()
        process = nil
        isEngineRunning = false
    }

    deinit {
        stopEngine()
    }
}
