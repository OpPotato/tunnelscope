import Darwin
import Foundation

@MainActor
final class ProbeEngineManager {
    let binaryPath: String

    private var process: Process?
    private var socketURL: URL?

    init(binaryPath: String? = nil) {
        if let path = binaryPath {
            self.binaryPath = path
        } else {
            let sourceDir = URL(fileURLWithPath: #file).deletingLastPathComponent()
            let projectRoot = sourceDir.deletingLastPathComponent()
            let fromSource = projectRoot.appendingPathComponent("build/probe-engine").path

            let candidates = [
                fromSource,
                "../../build/probe-engine",
                Bundle.main.path(forResource: "probe-engine", ofType: nil),
            ]

            for candidate in candidates {
                if let path = candidate, FileManager.default.fileExists(atPath: path) {
                    self.binaryPath = path
                    return
                }
            }
            self.binaryPath = fromSource
        }
    }

    func start() async throws -> URL {
        if let process {
            if process.isRunning, let socketURL {
                return socketURL
            }
            clearProcessIfTerminated(process)
        }

        guard FileManager.default.fileExists(atPath: binaryPath) else {
            throw ProbeEngineManagerError.binaryNotFound(binaryPath)
        }

        let socketURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("tunnelscope-\(UUID().uuidString).sock")
        try? FileManager.default.removeItem(at: socketURL)

        let process = Process()
        process.executableURL = URL(fileURLWithPath: binaryPath)
        process.arguments = []

        var environment = ProcessInfo.processInfo.environment
        environment["TUNNELSCOPE_SOCKET"] = socketURL.path
        process.environment = environment

        try process.run()

        self.process = process
        self.socketURL = socketURL

        return socketURL
    }

    func stop() {
        guard let process else {
            cleanupSocket()
            return
        }

        if process.isRunning {
            process.terminate()
            if !waitForExit(process, timeout: .milliseconds(750)) {
                kill(process.processIdentifier, SIGKILL)
                _ = waitForExit(process, timeout: .milliseconds(750))
            }
        }

        clearProcessIfTerminated(process)
    }

    func forceStop() {
        guard let process else {
            cleanupSocket()
            return
        }

        if process.isRunning {
            kill(process.processIdentifier, SIGKILL)
            _ = waitForExit(process, timeout: .milliseconds(750))
        }

        clearProcessIfTerminated(process)
    }

    private func waitForExit(_ process: Process, timeout: Duration) -> Bool {
        let deadline = ContinuousClock.now + timeout
        while process.isRunning && ContinuousClock.now < deadline {
            Thread.sleep(forTimeInterval: 0.02)
        }
        return !process.isRunning
    }

    private func clearProcessIfTerminated(_ process: Process) {
        guard !process.isRunning else { return }
        process.waitUntilExit()
        if self.process === process {
            self.process = nil
            cleanupSocket()
        }
    }

    private func cleanupSocket() {
        if let socketURL {
            try? FileManager.default.removeItem(at: socketURL)
        }
        socketURL = nil
    }
}

enum ProbeEngineManagerError: LocalizedError {
    case binaryNotFound(String)

    var errorDescription: String? {
        switch self {
        case .binaryNotFound(let path):
            return "Probe engine binary not found at: \(path)"
        }
    }
}
