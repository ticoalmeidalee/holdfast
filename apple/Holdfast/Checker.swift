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
        removeOrphans()
        return run(4, "", label: "Detection lists")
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

    // Only imports create these, and the actor runs one at a time, so any found here was left by a crash.
    // Older versions named them with a bare UUID.
    private func removeOrphans() {
        let items = (try? manager.contentsOfDirectory(at: support, includingPropertiesForKeys: nil)) ?? []
        for item in items where item.lastPathComponent.hasPrefix("staged-") || UUID(uuidString: item.lastPathComponent) != nil {
            try? manager.removeItem(at: item)
        }
    }

    private static func lowercased(_ bytes: Data.SubSequence) -> [UInt8] {
        bytes.map { (65...90).contains($0) ? $0 + 32 : $0 }
    }

    // Every SHA-256 in the text, one per line. Names, dates and other columns are left out.
    // Finds the same hashes as parse_hashes in core/src/lib.rs.
    private static func hashLines(_ bytes: Data) -> Data {
        let words = bytes.split { !((48...57).contains($0) || (65...90).contains($0) || (97...122).contains($0)) }
        let hashes = words.filter { word in
            word.count == 64 && word.allSatisfy { (48...57).contains($0) || (65...70).contains($0) || (97...102).contains($0) }
        }
        return lines(hashes.map(lowercased))
    }

    // The list without comments and blank lines. A line that is not a domain stays, so that validation still refuses it.
    private static func domainLines(_ bytes: Data) -> Data {
        let text = bytes.starts(with: [0xEF, 0xBB, 0xBF]) ? bytes.dropFirst(3) : bytes
        let isSpace: (UInt8) -> Bool = { $0 == 32 || (9...13).contains($0) }
        let names = text.split(separator: 10).map { line -> Data.SubSequence in
            let start = line.drop(while: isSpace)
            return start.prefix((start.lastIndex { !isSpace($0) }.map { $0 - start.startIndex + 1 }) ?? 0)
        }
        return lines(names.filter { !$0.isEmpty && $0.first != 35 }.map(lowercased))
    }

    private static func lines(_ items: [[UInt8]]) -> Data {
        var seen = Set<[UInt8]>()
        var output = Data()
        for item in items where seen.insert(item).inserted {
            output.append(contentsOf: item)
            output.append(10)
        }
        return output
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
        guard String(data: bytes, encoding: .utf8) != nil else {
            return CheckResult(source.lastPathComponent, "Choose a UTF-8 text list.")
        }
        // Only the indicators are kept, never the rest of the imported file.
        let list = hashes ? Self.hashLines(bytes) : Self.domainLines(bytes)
        try manager.createDirectory(at: support, withIntermediateDirectories: true)
        removeOrphans()
        let staged = support.appendingPathComponent("staged-" + UUID().uuidString)
        try list.write(to: staged, options: .atomic)
        defer { try? manager.removeItem(at: staged) }
        let result = run(hashes ? 2 : 3, staged.path, label: source.lastPathComponent)
        guard result.status == 0 else { return result }
        try Task.checkCancellation()
        // Publish exactly the bytes validated, even if the external file changed meanwhile.
        try list.write(to: support.appendingPathComponent(hashes ? "hashes.txt" : "domains.txt"), options: .atomic)
        return result
    }
}
