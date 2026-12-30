import Foundation

enum Selection {
    case files, folder, hashes, domains

    var isList: Bool { self == .hashes || self == .domains }
}

struct CheckResult: Identifiable {
    let id = UUID()
    let name: String
    let message: String
    let status: Int32

    init(_ name: String, _ message: String, status: Int32 = 2) {
        self.name = name
        self.message = message
        self.status = status
    }
}

// One worker across windows keeps imports and scans from interleaving.
actor Checker {
    static let shared = Checker()
    private let manager = FileManager.default
    private let maxItems = 128
    private let maxList = 16 * 1024 * 1024

    private var support: URL {
        URL.applicationSupportDirectory.appendingPathComponent("Holdfast", isDirectory: true)
    }

    private func installed(_ name: String) -> String {
        let url = support.appendingPathComponent(name)
        return manager.fileExists(atPath: url.path) ? url.path : ""
    }

    private func run(_ mode: Int32, _ input: String, label: String) -> CheckResult {
        var message = [CChar](repeating: 0, count: 1024)
        let capacity = message.count
        let code = hf_check(mode, input, installed("hashes.txt"), installed("domains.txt"), &message, capacity)
        message[capacity - 1] = 0
        return CheckResult(label, String(cString: message), status: code)
    }

    func coverage() -> CheckResult {
        run(4, "", label: "Detection lists")
    }

    nonisolated static func host(_ input: String) -> String? {
        let text = input.trimmingCharacters(in: .whitespacesAndNewlines)
        guard text.utf8.count <= 8192, !text.contains("\\"),
              text.rangeOfCharacter(from: .whitespacesAndNewlines.union(.controlCharacters)) == nil,
              let parts = URLComponents(string: text),
              let scheme = parts.scheme?.lowercased(), ["http", "https"].contains(scheme),
              parts.user == nil, parts.password == nil,
              let host = parts.url?.host(percentEncoded: false)?.lowercased(),
              !host.isEmpty, host.utf8.allSatisfy({ (97...122).contains($0) || (48...57).contains($0) || $0 == 45 || $0 == 46 })
        else { return nil }
        return host
    }

    func link(_ text: String) -> CheckResult {
        guard let host = Self.host(text) else {
            return CheckResult("Check the link", "Enter a complete HTTP or HTTPS address with a domain and no login details.")
        }
        return run(1, host, label: host)
    }

    func check(_ selection: Selection, urls: [URL]) -> [CheckResult] {
        var results = [CheckResult]()
        for url in urls.prefix(maxItems) {
            if Task.isCancelled { break }
            let access = url.startAccessingSecurityScopedResource()
            defer { if access { url.stopAccessingSecurityScopedResource() } }
            let name = url.lastPathComponent
            do {
                guard url.isFileURL else { throw CocoaError(.fileReadUnsupportedScheme) }
                let info = try url.resourceValues(forKeys: [.isSymbolicLinkKey, .isRegularFileKey, .isDirectoryKey])
                guard info.isSymbolicLink == false else { throw CocoaError(.fileReadNoPermission) }
                if selection == .folder && info.isDirectory == true {
                    results.append(contentsOf: folder(url))
                } else if info.isRegularFile == true {
                    if selection.isList {
                        results.append(try install(url, hashes: selection == .hashes))
                    } else {
                        results.append(run(0, url.path, label: name))
                    }
                } else {
                    results.append(CheckResult(name, "Choose a regular file. Links and special files are skipped."))
                }
            } catch {
                results.append(CheckResult(name, error.localizedDescription))
            }
        }
        if Task.isCancelled {
            results.append(CheckResult("Stopped", "The selection was not fully checked."))
        } else if urls.count > maxItems {
            results.append(CheckResult("Selection limited", "Only the first \(maxItems) items were checked."))
        } else if results.isEmpty {
            results.append(CheckResult("Nothing checked", "Choose one or more files."))
        }
        return results
    }

    private func folder(_ root: URL) -> [CheckResult] {
        let keys: [URLResourceKey] = [.isRegularFileKey, .isSymbolicLinkKey, .isDirectoryKey]
        var unreadable = false
        guard let walk = manager.enumerator(at: root, includingPropertiesForKeys: keys, options: [],
                                          errorHandler: { _, _ in unreadable = true; return false }) else {
            return [CheckResult(root.lastPathComponent, "Could not open this folder.")]
        }
        let rootPath = root.standardizedFileURL.path
        let prefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
        var rows = [CheckResult]()
        var visited = 0
        for case let file as URL in walk {
            if Task.isCancelled { break }
            if visited >= maxItems {
                rows.append(CheckResult("Folder limited", "Stopped after \(maxItems) entries, including directories."))
                break
            }
            visited += 1
            let fullPath = file.standardizedFileURL.path
            let name = fullPath.hasPrefix(prefix) ? String(fullPath.dropFirst(prefix.count)) : file.lastPathComponent
            guard let info = try? file.resourceValues(forKeys: Set(keys)), info.isSymbolicLink == false else {
                walk.skipDescendants()
                rows.append(CheckResult(name, "Skipped a link or unreadable item."))
                continue
            }
            if info.isDirectory == true { continue }
            if info.isRegularFile == true {
                rows.append(run(0, file.path, label: name))
            } else {
                rows.append(CheckResult(name, "Skipped a special file."))
            }
        }
        if unreadable { rows.append(CheckResult(root.lastPathComponent, "Folder traversal stopped at an unreadable item.")) }
        return rows
    }

    private func install(_ source: URL, hashes: Bool) throws -> CheckResult {
        let file = try FileHandle(forReadingFrom: source)
        defer { try? file.close() }
        var bytes = Data()
        while let part = try file.read(upToCount: 65536), !part.isEmpty {
            guard bytes.count + part.count <= maxList else {
                return CheckResult(source.lastPathComponent, "Choose a list up to 16 MiB.")
            }
            bytes.append(part)
        }
        try manager.createDirectory(at: support, withIntermediateDirectories: true)
        let staged = support.appendingPathComponent(UUID().uuidString)
        try bytes.write(to: staged, options: .atomic)
        defer { try? manager.removeItem(at: staged) }
        let result = run(hashes ? 2 : 3, staged.path, label: source.lastPathComponent)
        guard result.status == 0 else { return result }
        try Task.checkCancellation()
        // Publish exactly the bytes validated, even if the external file changed meanwhile.
        try bytes.write(to: support.appendingPathComponent(hashes ? "hashes.txt" : "domains.txt"), options: .atomic)
        return result
    }
}
