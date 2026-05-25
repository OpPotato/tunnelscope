import SwiftUI

struct ScanView: View {
    @ObservedObject var viewModel: ScanViewModel

    var body: some View {
        VStack(spacing: 20) {
            Spacer()

            Image(systemName: "antenna.radiowaves.left.and.right")
                .font(.system(size: 60))
                .foregroundColor(.accentColor)

            Text("VPN Leak Detector")
                .font(.largeTitle)
                .fontWeight(.bold)

            Text("Run a comprehensive scan to detect DNS leaks, IP leaks, WebRTC leaks, and other network inconsistencies.")
                .multilineTextAlignment(.center)
                .foregroundColor(.secondary)
                .padding(.horizontal)

            if let error = viewModel.error {
                Text(error)
                    .foregroundColor(.red)
                    .padding()
            }

            VStack(alignment: .leading, spacing: 8) {
                Toggle("Use external diagnostic providers", isOn: $viewModel.externalProvidersEnabled)
                Toggle("Run Chrome browser tests", isOn: $viewModel.includeBrowserTests)
                Toggle("Run Chrome WebRTC tests", isOn: $viewModel.includeWebRTCTests)

                if viewModel.externalProvidersEnabled {
                    Text("External DNS/IP providers may receive diagnostic lookup requests during the scan.")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
            .frame(maxWidth: 360, alignment: .leading)
            .disabled(viewModel.isScanning)

            Button(action: { viewModel.startScan() }) {
                Label("Start Scan", systemImage: "play.fill")
                    .font(.headline)
            }
            .buttonStyle(.borderedProminent)
            .controlSize(.large)
            .disabled(viewModel.isScanning)

            Spacer()
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
