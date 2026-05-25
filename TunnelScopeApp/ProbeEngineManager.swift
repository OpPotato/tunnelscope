import Foundation

struct ProbeEngineManager {
    let binaryPath: String

    init(binaryPath: String? = nil) {
        if let path = binaryPath {
            self.binaryPath = path
        } else {
            // Resolve relative to this source file so it works regardless of CWD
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

    func runScan() async -> DiagnosticReport? {
        guard FileManager.default.fileExists(atPath: binaryPath) else {
            print("Probe engine binary not found at: \(binaryPath)")
            return nil
        }

        let process = Process()
        process.executableURL = URL(fileURLWithPath: binaryPath)
        process.arguments = ["--run-scan"]

        let pipe = Pipe()
        process.standardOutput = pipe

        do {
            try process.run()
            process.waitUntilExit()

            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            guard let jsonString = String(data: data, encoding: .utf8) else {
                print("Failed to read process output")
                return nil
            }

            return parseReport(jsonString: jsonString)
        } catch {
            print("Failed to run scan: \(error)")
            return nil
        }
    }

    private func parseReport(jsonString: String) -> DiagnosticReport? {
        guard let data = jsonString.data(using: .utf8) else { return nil }

        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase

        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let dateString = try container.decode(String.self)

            let baseString = dateString.replacingOccurrences(
                of: "\\.\\d+",
                with: "",
                options: .regularExpression
            )

            let formatter = DateFormatter()
            formatter.locale = Locale(identifier: "en_US_POSIX")
            formatter.timeZone = TimeZone(secondsFromGMT: 0)
            formatter.dateFormat = "yyyy-MM-dd'T'HH:mm:ssZ"
            if let date = formatter.date(from: baseString) {
                return date
            }

            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid date: \(dateString)"
            )
        }

        do {
            return try decoder.decode(DiagnosticReport.self, from: data)
        } catch {
            print("Failed to parse report: \(error)")
            return nil
        }
    }
}
