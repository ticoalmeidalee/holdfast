import SwiftUI
import UniformTypeIdentifiers

@main
struct HoldfastApp: App {
    init() {
        #if DEBUG
        assert(Checker.host("https://EXAMPLE.org:8443/a?secret=1") == "example.org")
        assert(Checker.host("file:///private/example") == nil)
        assert(Checker.host("https://name@example.org") == nil)
        assert(Checker.host("https://example.org\\@other.org") == nil)
        #endif
    }

    var body: some Scene {
        WindowGroup {
            ScannerView()
        }
    }
}

private struct ScannerView: View {
    @Environment(\.colorScheme) private var scheme
    @State private var selection = Selection.files
    @State private var importing = false
    @State private var address = ""
    @State private var coverage: CheckResult?
    @State private var results = [CheckResult]()
    @State private var resultIsImport = false
    @State private var running: Task<Void, Never>?

    private var accent: Color {
        scheme == .dark ? Color(red: 0.40, green: 0.85, blue: 0.72) : Color(red: 0.11, green: 0.38, blue: 0.33)
    }

    private var reportTitle: String {
        if resultIsImport { return results.first?.status == 0 ? "List imported" : "Import incomplete" }
        let matches = results.filter { $0.status == 1 }.count
        let missing = results.filter { $0.status == 2 }.count
        if matches > 0 { return missing > 0 ? "Match found. Check incomplete." : "Match found" }
        return missing > 0 ? "Check incomplete" : "No known matches"
    }

    var body: some View {
        NavigationStack {
            List {
                if running != nil {
                    Section {
                        HStack {
                            ProgressView().controlSize(.small)
                            Text("Checking locally…")
                            Spacer()
                            Button("Stop") { running?.cancel() }
                        }
                    }
                } else if !results.isEmpty {
                    Section {
                        ForEach(results) { item in
                            resultRow(item)
                        }
                    } header: {
                        Text(reportTitle).font(.headline).textCase(nil)
                    } footer: {
                        if !resultIsImport { Text("An unlisted file or domain can still be dangerous.") }
                    }
                }
                Section {
                    VStack(alignment: .leading, spacing: 12) {
                        Label("On-demand checks", systemImage: "shield.lefthalf.filled")
                            .font(.title3.bold()).foregroundStyle(accent)
                        Text("Check files you choose. Holdfast leaves the originals untouched and does not monitor this device.")
                            .font(.callout)
                        Button {
                            pick(.files)
                        } label: {
                            Label("Choose files", systemImage: "doc.badge.plus")
                                .frame(maxWidth: .infinity, minHeight: 34)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(Color(red: 0.11, green: 0.38, blue: 0.33))
                        #if os(macOS)
                        Button("Choose folder…") { pick(.folder) }
                            .buttonStyle(.bordered)
                        #endif
                    }
                    .padding(.vertical, 8)
                } footer: {
                    Text("Up to 128 entries per check and 32 MiB per file. ZIP contents are limited to 32 MiB total.")
                }
                .disabled(running != nil)

                Section {
                    TextField("https://example.org", text: $address)
                        .accessibilityLabel("Web address")
                        .autocorrectionDisabled()
                        #if os(iOS)
                        .textInputAutocapitalization(.never)
                        .keyboardType(.URL)
                        #endif
                        .onSubmit(checkLink)
                    Button { checkLink() } label: {
                        Label("Check domain", systemImage: "link")
                    }
                    .disabled(address.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                } header: {
                    Text("Link check")
                } footer: {
                    Text("Only the domain is checked against your local list. Holdfast never visits the link.")
                }
                .disabled(running != nil)

                Section {
                    if let coverage {
                        Text(coverage.message).font(.callout).monospacedDigit()
                    } else {
                        ProgressView("Reading saved lists…")
                    }
                    Button("Import SHA-256 hashes") { pick(.hashes) }
                    Button("Import domains") { pick(.domains) }
                    if let url = URL(string: "https://github.com/ShadowWhisperer/BlockLists/tree/master/Lists") {
                        Link(destination: url) {
                            Label("Browse lists on GitHub", systemImage: "arrow.up.right.square")
                        }
                    }
                } header: {
                    Text("Detection lists")
                } footer: {
                    Text("Use trusted text lists up to 16 MiB. For domains, save the raw Malware or Scam file from GitHub, then import it here. Each valid import replaces the list of that type. Refresh lists manually.")
                }
                .disabled(running != nil)
            }
            .navigationTitle("Holdfast")
        }
        .tint(accent)
        .task { coverage = await Checker.shared.coverage() }
        .fileImporter(isPresented: $importing, allowedContentTypes: selection == .folder ? [.folder] : [.data],
                      allowsMultipleSelection: selection == .files) { result in
            switch result {
            case .success(let files):
                let action = selection
                start(isImport: action.isList) { await Checker.shared.check(action, urls: files) }
            case .failure(let error):
                resultIsImport = selection.isList
                results = [CheckResult("Could not open selection", error.localizedDescription)]
            }
        }
    }

    private func resultRow(_ item: CheckResult) -> some View {
        let icon = item.status == 1 ? "exclamationmark.octagon.fill" :
            (item.status == 0 ? "info.circle" : "exclamationmark.triangle.fill")
        let color: Color = item.status == 1 ? .red : (item.status == 0 ? accent : .orange)
        return HStack(alignment: .top, spacing: 12) {
            Image(systemName: icon).foregroundStyle(color).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 5) {
                Text(item.name).font(.headline)
                Text(item.message).font(.callout).textSelection(.enabled)
            }
        }
        .padding(.vertical, 4)
        .accessibilityElement(children: .combine)
    }

    private func pick(_ selection: Selection) {
        self.selection = selection
        importing = true
    }

    private func checkLink() {
        let text = address
        start(isImport: false) { [await Checker.shared.link(text)] }
    }

    private func start(isImport: Bool, work: @escaping () async -> [CheckResult]) {
        guard running == nil else { return }
        results = []
        resultIsImport = isImport
        running = Task { @MainActor in
            results = await work()
            coverage = await Checker.shared.coverage()
            running = nil
        }
    }
}
