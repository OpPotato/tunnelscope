import SwiftUI

struct ScanProgressView: View {
    @ObservedObject var viewModel: ScanViewModel

    var body: some View {
        VStack(spacing: 20) {
            Spacer()

            Image(systemName: "antenna.radiowaves.left.and.right")
                .font(.system(size: 60))
                .foregroundColor(.accentColor)

            Text("Scanning...")
                .font(.title)
                .fontWeight(.bold)

            ProgressView(value: viewModel.progress)
                .progressViewStyle(.linear)
                .frame(maxWidth: 300)

            Text("\(Int(viewModel.progress * 100))%")
                .font(.title2)
                .monospacedDigit()
                .foregroundColor(.secondary)

            Spacer()

            Button(action: { viewModel.stopScan() }) {
                Label("Cancel", systemImage: "xmark.circle.fill")
            }
            .buttonStyle(.bordered)
        }
        .padding()
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
