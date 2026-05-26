import SwiftUI

struct ContentView: View {
    @StateObject private var viewModel = ScanViewModel()

    var body: some View {
        NavigationSplitView {
            SidebarView(viewModel: viewModel)
        } detail: {
            MainContentView(viewModel: viewModel)
        }
    }
}

struct SidebarView: View {
    @ObservedObject var viewModel: ScanViewModel

    var body: some View {
        List {
            NavigationLink(destination: ScanFlowView(viewModel: viewModel)) {
                Label("Scan", systemImage: "antenna.radiowaves.left.and.right")
            }

            if let report = viewModel.currentReport {
                NavigationLink(destination: ReportView(report: report)) {
                    Label("Report", systemImage: "doc.text.magnifyingglass")
                }
            }
        }
        .listStyle(.sidebar)
    }
}

struct MainContentView: View {
    @ObservedObject var viewModel: ScanViewModel

    var body: some View {
        ScanFlowView(viewModel: viewModel)
    }
}

struct ScanFlowView: View {
    @ObservedObject var viewModel: ScanViewModel

    var body: some View {
        if viewModel.isScanning {
            ScanProgressView(viewModel: viewModel)
        } else {
            ScanView(viewModel: viewModel)
        }
    }
}
