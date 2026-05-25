import SwiftUI

struct ScanProgressView: View {
    @ObservedObject var viewModel: ScanViewModel

    var body: some View {
        VStack(spacing: 20) {
            ProgressView(value: viewModel.progress) {
                Text("Scanning...")
            }
            .progressViewStyle(.linear)
            .padding()

            Text("\(Int(viewModel.progress * 100))%")
                .font(.title2)
                .monospacedDigit()

            if !viewModel.events.isEmpty {
                List(viewModel.events) { event in
                    EventRow(event: event)
                }
                .listStyle(.plain)
            }

            Button(action: { viewModel.stopScan() }) {
                Label("Stop", systemImage: "stop.fill")
            }
            .buttonStyle(.bordered)
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct EventRow: View {
    let event: ScanEvent

    var body: some View {
        HStack {
            Image(systemName: statusIcon)
                .foregroundColor(statusColor)

            VStack(alignment: .leading) {
                Text(event.probeType)
                    .font(.headline)
                Text(event.status)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }

            Spacer()

            if let error = event.error {
                Text(error)
                    .font(.caption)
                    .foregroundColor(.red)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 4)
    }

    var statusIcon: String {
        switch event.status {
        case "completed": return "checkmark.circle.fill"
        case "failed": return "xmark.circle.fill"
        default: return "arrow.clockwise"
        }
    }

    var statusColor: Color {
        switch event.status {
        case "completed": return .green
        case "failed": return .red
        default: return .blue
        }
    }
}
