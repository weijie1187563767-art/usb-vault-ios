import Foundation
import CryptoKit
import CommonCrypto

// MARK: - 错误

enum VaultError: LocalizedError {
    case message(String)
    case wrongPassword
    case oldFormat

    var errorDescription: String? {
        switch self {
        case .message(let text): return text
        case .wrongPassword: return "密码错误，或保险箱文件已损坏。"
        case .oldFormat: return "这是旧版 UVLT001 保险箱，请先在电脑端用新版工具解锁并锁定一次升级为 v2。"
        }
    }
}

// MARK: - 清单结构（与 Windows 端 JSON 字段一致）

struct VaultEntry: Codable {
    let path: String
    let type: String        // "dir" | "file"
    let size: Int64?
    let mtime: Int64?
}

struct VaultManifest: Codable {
    let version: Int
    let entries: [VaultEntry]
}

// MARK: - 容器 UVLT002 读写

enum VaultCrypto {
    static let vaultFileName = "SystemVolumeInfo.dat"
    static let headerSize = 52
    static let defaultIterations: UInt32 = 600_000
    static let defaultChunkSize = 4 * 1024 * 1024
    static let tagLength = 16
    static let maxManifestBytes = 16 * 1024 * 1024
    static let maxPlainLength: Int64 = 256 * 1024 * 1024 * 1024

    private static let magicV2: [UInt8] = [0x55, 0x56, 0x4C, 0x54, 0x30, 0x30, 0x32, 0x00] // "UVLT002\0"
    private static let magicV1: [UInt8] = [0x55, 0x56, 0x4C, 0x54, 0x30, 0x30, 0x31, 0x00] // "UVLT001\0"

    // MARK: 头部

    struct Header {
        let raw: Data
        let iterations: UInt32
        let salt: Data
        let prefix: Data
        let chunkSize: Int
        let plainLength: Int64
    }

    static func buildHeader(iterations: UInt32, salt: Data, prefix: Data,
                            chunkSize: Int, plainLength: Int64) -> Data {
        var out = Data()
        out.append(contentsOf: magicV2)
        out.append(1)                 // kdf_id = PBKDF2-HMAC-SHA256
        out.append(0)                 // flags
        out.append(0); out.append(0)  // reserved
        out.append(contentsOf: le32(iterations))
        out.append(salt)
        out.append(prefix)
        out.append(contentsOf: le32(UInt32(chunkSize)))
        out.append(contentsOf: le64(UInt64(plainLength)))
        return out
    }

    static func parseHeader(_ raw: Data) throws -> Header {
        guard raw.count == headerSize else { throw VaultError.message("保险箱头部不完整。") }
        let b = [UInt8](raw)
        if Array(b[0..<8]) == magicV1 { throw VaultError.oldFormat }
        guard Array(b[0..<8]) == magicV2 else { throw VaultError.message("这不是受支持的保险箱文件。") }
        guard b[8] == 1, b[9] == 0, b[10] == 0, b[11] == 0 else {
            throw VaultError.message("保险箱使用了不受支持的格式参数。")
        }
        let iterations = readU32(b, 12)
        let salt = Data(b[16..<32])
        let prefix = Data(b[32..<40])
        let chunkSize = Int(readU32(b, 40))
        let plainLength = Int64(bitPattern: readU64(b, 44))
        guard iterations >= 100_000, iterations <= 5_000_000 else {
            throw VaultError.message("保险箱头部的密钥派生参数异常。")
        }
        guard chunkSize >= 64 * 1024, chunkSize <= 64 * 1024 * 1024 else {
            throw VaultError.message("保险箱分块大小异常。")
        }
        guard plainLength >= 0, plainLength <= maxPlainLength else {
            throw VaultError.message("保险箱内容超过大小限制。")
        }
        return Header(raw: raw, iterations: iterations, salt: salt, prefix: prefix,
                      chunkSize: chunkSize, plainLength: plainLength)
    }

    static func looksLikeV1(_ url: URL) -> Bool {
        guard let handle = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? handle.close() }
        let data = (try? handle.read(upToCount: 8)) ?? Data()
        return Array(data) == magicV1
    }

    // MARK: 密钥派生

    static func deriveKey(password: String, salt: Data, iterations: UInt32) throws -> SymmetricKey {
        let pw = Array(password.utf8)
        var derived = [UInt8](repeating: 0, count: 32)
        let status = pw.withUnsafeBufferPointer { pwBuf -> Int32 in
            salt.withUnsafeBytes { saltRaw -> Int32 in
                let saltPtr = saltRaw.bindMemory(to: UInt8.self).baseAddress
                let pwPtr = pwBuf.baseAddress.map { UnsafeRawPointer($0).assumingMemoryBound(to: Int8.self) }
                return CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    pwPtr, pw.count,
                    saltPtr, salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                    iterations,
                    &derived, derived.count
                )
            }
        }
        guard status == kCCSuccess else { throw VaultError.message("密钥派生失败。") }
        return SymmetricKey(data: Data(derived))
    }

    // MARK: 分块写入

    final class ChunkWriter {
        private let handle: FileHandle
        private let key: SymmetricKey
        private let prefix: Data
        private let header: Data
        private let chunkSize: Int
        private let total: Int64
        private var buffer = Data()
        private var produced: Int64 = 0
        private var index = 0

        init(handle: FileHandle, key: SymmetricKey, prefix: Data, header: Data,
             chunkSize: Int, total: Int64) {
            self.handle = handle
            self.key = key
            self.prefix = prefix
            self.header = header
            self.chunkSize = chunkSize
            self.total = total
        }

        private func flush(final: Bool) throws {
            let nonceData = prefix + be32(UInt32(index))
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let aad = makeAAD(header: header, index: index, final: final)
            let box = try AES.GCM.seal(buffer, using: key, nonce: nonce, authenticating: aad)
            try handle.write(contentsOf: box.ciphertext)
            try handle.write(contentsOf: box.tag)
            buffer.removeAll(keepingCapacity: true)
            index += 1
        }

        func write(_ data: Data) throws {
            var offset = 0
            while offset < data.count {
                let room = chunkSize - buffer.count
                let take = min(room, data.count - offset)
                let start = data.index(data.startIndex, offsetBy: offset)
                let end = data.index(start, offsetBy: take)
                buffer.append(data[start..<end])
                offset += take
                produced += Int64(take)
                if produced > total { throw VaultError.message("写入内容超出声明长度。") }
                if buffer.count == chunkSize {
                    try flush(final: produced == total)
                }
            }
        }

        func finish() throws {
            guard produced == total else { throw VaultError.message("实际写入长度与声明不一致。") }
            if !buffer.isEmpty { try flush(final: true) }
        }
    }

    // MARK: 分块读取

    final class ChunkReader {
        private let handle: FileHandle
        private let key: SymmetricKey
        private let prefix: Data
        private let header: Data
        private let chunkSize: Int
        private let totalChunks: Int
        private var index = 0
        private var remaining: Int64
        private var buffer = Data()
        private var bufferPos = 0

        init(handle: FileHandle, key: SymmetricKey, prefix: Data, header: Data,
             chunkSize: Int, plainLength: Int64) {
            self.handle = handle
            self.key = key
            self.prefix = prefix
            self.header = header
            self.chunkSize = chunkSize
            self.remaining = plainLength
            self.totalChunks = Int((plainLength + Int64(chunkSize) - 1) / Int64(chunkSize))
        }

        private func nextChunk() throws {
            guard index < totalChunks else { return }
            let plen = Int(min(Int64(chunkSize), remaining))
            let ciphertext = try readExactly(handle, plen)
            let tag = try readExactly(handle, VaultCrypto.tagLength)
            let nonceData = prefix + be32(UInt32(index))
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let aad = VaultCrypto.makeAAD(header: header, index: index, final: index == totalChunks - 1)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            do {
                let plain = try AES.GCM.open(box, using: key, authenticating: aad)
                buffer = plain
                bufferPos = 0
            } catch {
                throw VaultError.wrongPassword
            }
            remaining -= Int64(plen)
            index += 1
        }

        func read(count: Int) throws -> Data {
            var out = Data()
            while out.count < count {
                if bufferPos >= buffer.count {
                    if index >= totalChunks { break }
                    try nextChunk()
                    continue
                }
                let avail = buffer.count - bufferPos
                let take = min(avail, count - out.count)
                let start = buffer.index(buffer.startIndex, offsetBy: bufferPos)
                let end = buffer.index(start, offsetBy: take)
                out.append(buffer[start..<end])
                bufferPos += take
            }
            return out
        }

        func readExact(count: Int) throws -> Data {
            let data = try read(count: count)
            guard data.count == count else { throw VaultError.message("保险箱内容长度不足。") }
            return data
        }
    }

    // MARK: 加密目录

    static func createEmptyVault(at vaultURL: URL, password: String) throws {
        guard password.count >= 8 else { throw VaultError.message("密码至少需要 8 个字符。") }
        let fm = FileManager.default
        let tempDir = fm.temporaryDirectory.appendingPathComponent("usbvault-empty-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: tempDir, withIntermediateDirectories: true)
        defer { try? fm.removeItem(at: tempDir) }
        try encryptDirectory(root: tempDir, to: vaultURL, password: password)
    }

    static func encryptDirectory(root: URL, to vaultURL: URL, password: String,
                                 iterations: UInt32 = defaultIterations,
                                 chunkSize: Int = defaultChunkSize) throws {
        guard password.count >= 8 else { throw VaultError.message("密码至少需要 8 个字符。") }
        let fm = FileManager.default
        guard fm.fileExists(atPath: root.path) else { throw VaultError.message("要加密的目录不存在。") }

        var dirEntries: [VaultEntry] = []
        var filePairs: [(entry: VaultEntry, url: URL)] = []
        var total: Int64 = 0

        let rootPath = root.standardizedFileURL.path
        let keys: Set<URLResourceKey> = [.isDirectoryKey, .isRegularFileKey, .isSymbolicLinkKey,
                                         .fileSizeKey, .contentModificationDateKey]
        guard let enumerator = fm.enumerator(at: root, includingPropertiesForKeys: Array(keys), options: []) else {
            throw VaultError.message("无法读取目录。")
        }
        for case let url as URL in enumerator {
            let rv = try url.resourceValues(forKeys: keys)
            if rv.isSymbolicLink == true {
                enumerator.skipDescendants()
                continue
            }
            let full = url.standardizedFileURL.path
            guard full.hasPrefix(rootPath + "/") else { continue }
            let rel = String(full.dropFirst(rootPath.count + 1))
            try validateRelativePath(rel)
            let mtime = Int64((rv.contentModificationDate ?? Date()).timeIntervalSince1970)
            if rv.isDirectory == true {
                dirEntries.append(VaultEntry(path: rel, type: "dir", size: nil, mtime: mtime))
            } else if rv.isRegularFile == true {
                let size = Int64(rv.fileSize ?? 0)
                total += size
                if total > maxPlainLength { throw VaultError.message("目录内容超过 256 GB 限制。") }
                let entry = VaultEntry(path: rel, type: "file", size: size, mtime: mtime)
                filePairs.append((entry, url))
            }
        }
        dirEntries.sort { $0.path < $1.path }
        filePairs.sort { $0.entry.path < $1.entry.path }

        let manifest = VaultManifest(version: 2, entries: dirEntries + filePairs.map { $0.entry })
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        let manifestData = try encoder.encode(manifest)
        guard manifestData.count <= maxManifestBytes else { throw VaultError.message("文件清单过大。") }

        let plainLength = Int64(4 + manifestData.count) + total
        let salt = randomBytes(16)
        let prefix = randomBytes(8)
        let header = buildHeader(iterations: iterations, salt: salt, prefix: prefix,
                                 chunkSize: chunkSize, plainLength: plainLength)
        let key = try deriveKey(password: password, salt: salt, iterations: iterations)

        let dir = vaultURL.deletingLastPathComponent()
        let tmpURL = dir.appendingPathComponent(vaultURL.lastPathComponent + ".new")
        try? fm.removeItem(at: tmpURL)
        guard fm.createFile(atPath: tmpURL.path, contents: nil) else {
            throw VaultError.message("无法在 U 盘目录写入保险箱，请检查权限或剩余空间。")
        }
        do {
            let handle = try FileHandle(forWritingTo: tmpURL)
            do {
                try handle.write(contentsOf: header)
                let writer = ChunkWriter(handle: handle, key: key, prefix: prefix, header: header,
                                         chunkSize: chunkSize, total: plainLength)
                try writer.write(le32(UInt32(manifestData.count)))
                try writer.write(manifestData)
                let readSize = 1024 * 1024
                for pair in filePairs {
                    let size = pair.entry.size ?? 0
                    var remaining = size
                    let src = try FileHandle(forReadingFrom: pair.url)
                    do {
                        while remaining > 0 {
                            let want = Int(min(Int64(readSize), remaining))
                            guard let chunk = try src.read(upToCount: want), !chunk.isEmpty else {
                                throw VaultError.message("文件在加密过程中被修改或截断：\(pair.entry.path)")
                            }
                            try writer.write(chunk)
                            remaining -= Int64(chunk.count)
                        }
                    } catch {
                        try? src.close()
                        throw error
                    }
                    try? src.close()
                }
                try writer.finish()
                try handle.synchronize()
                try handle.close()
            } catch {
                try? handle.close()
                throw error
            }
            if fm.fileExists(atPath: vaultURL.path) {
                do {
                    _ = try fm.replaceItemAt(vaultURL, withItemAt: tmpURL)
                } catch {
                    try fm.removeItem(at: vaultURL)
                    try fm.moveItem(at: tmpURL, to: vaultURL)
                }
            } else {
                try fm.moveItem(at: tmpURL, to: vaultURL)
            }
        } catch {
            try? fm.removeItem(at: tmpURL)
            throw error
        }
    }

    // MARK: 解密到目录

    static func extract(vaultURL: URL, to destURL: URL, password: String) throws {
        let fm = FileManager.default
        if fm.fileExists(atPath: destURL.path) {
            let leftover = (try? fm.contentsOfDirectory(atPath: destURL.path)) ?? []
            if !leftover.isEmpty { throw VaultError.message("目标目录非空，已停止解锁。") }
        }
        let createdDest: Bool
        if fm.fileExists(atPath: destURL.path) {
            createdDest = false
        } else {
            try fm.createDirectory(at: destURL, withIntermediateDirectories: true)
            createdDest = true
        }

        do {
            let handle = try FileHandle(forReadingFrom: vaultURL)
            defer { try? handle.close() }
            let rawHeader = try readExactly(handle, headerSize)
            let header = try parseHeader(rawHeader)
            let attrs = try fm.attributesOfItem(atPath: vaultURL.path)
            let fileSize = (attrs[.size] as? NSNumber)?.int64Value ?? -1
            let totalChunks = (header.plainLength + Int64(header.chunkSize) - 1) / Int64(header.chunkSize)
            let expected = Int64(headerSize) + header.plainLength + totalChunks * Int64(tagLength)
            guard fileSize == expected else { throw VaultError.message("保险箱文件长度异常，可能已损坏。") }

            let key = try deriveKey(password: password, salt: header.salt, iterations: header.iterations)
            let reader = ChunkReader(handle: handle, key: key, prefix: header.prefix, header: rawHeader,
                                     chunkSize: header.chunkSize, plainLength: header.plainLength)

            let lenData = try reader.readExact(count: 4)
            let manifestLen = Int(readU32([UInt8](lenData), 0))
            guard manifestLen > 0, manifestLen <= maxManifestBytes else {
                throw VaultError.message("文件清单长度异常。")
            }
            let manifestData = try reader.readExact(count: manifestLen)
            let manifest: VaultManifest
            do {
                manifest = try JSONDecoder().decode(VaultManifest.self, from: manifestData)
            } catch {
                throw VaultError.message("文件清单已损坏。")
            }
            guard manifest.version == 2 else { throw VaultError.message("文件清单版本不受支持。") }

            var seen = Set<String>()
            var totalFiles: Int64 = 0
            for entry in manifest.entries {
                try validateRelativePath(entry.path)
                guard entry.type == "dir" || entry.type == "file" else {
                    throw VaultError.message("文件清单条目类型异常。")
                }
                guard seen.insert(entry.path).inserted else {
                    throw VaultError.message("文件清单存在重复路径。")
                }
                if entry.type == "file" {
                    guard let size = entry.size, size >= 0 else { throw VaultError.message("文件大小异常。") }
                    totalFiles += size
                }
            }
            guard Int64(4 + manifestLen) + totalFiles == header.plainLength else {
                throw VaultError.message("文件清单与内容长度不一致。")
            }

            let destBase = destURL.standardizedFileURL.path
            func targetURL(_ rel: String) throws -> URL {
                var target = destURL
                for part in rel.split(separator: "/") {
                    target.appendPathComponent(String(part))
                }
                guard target.standardizedFileURL.path.hasPrefix(destBase + "/") else {
                    throw VaultError.message("保险箱内含越界路径。")
                }
                return target
            }

            var dirTargets: [(URL, Int64?)] = []
            for entry in manifest.entries where entry.type == "dir" {
                let target = try targetURL(entry.path)
                try fm.createDirectory(at: target, withIntermediateDirectories: true)
                dirTargets.append((target, entry.mtime))
            }
            for entry in manifest.entries where entry.type == "file" {
                let size = entry.size ?? 0
                let target = try targetURL(entry.path)
                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
                if !fm.createFile(atPath: target.path, contents: nil) {
                    throw VaultError.message("无法写入文件：\(entry.path)")
                }
                let out = try FileHandle(forWritingTo: target)
                do {
                    var remaining = size
                    let step = 1024 * 1024
                    while remaining > 0 {
                        let want = Int(min(Int64(step), remaining))
                        let chunk = try reader.readExact(count: want)
                        try out.write(contentsOf: chunk)
                        remaining -= Int64(chunk.count)
                    }
                    try? out.close()
                } catch {
                    try? out.close()
                    throw error
                }
                if let mtime = entry.mtime {
                    let date = Date(timeIntervalSince1970: Double(mtime))
                    try? fm.setAttributes([.modificationDate: date], ofItemAtPath: target.path)
                }
            }
            for (target, mtime) in dirTargets.reversed() {
                if let mtime = mtime {
                    let date = Date(timeIntervalSince1970: Double(mtime))
                    try? fm.setAttributes([.modificationDate: date], ofItemAtPath: target.path)
                }
            }
        } catch {
            if createdDest { try? fm.removeItem(at: destURL) }
            throw error
        }
    }
}

// MARK: - 工具函数

func validateRelativePath(_ rel: String) throws {
    if rel.isEmpty || rel.contains("\\") || rel.contains(":") || rel.contains("\0") {
        throw VaultError.message("保险箱内含非法路径。")
    }
    if rel.hasPrefix("/") { throw VaultError.message("保险箱内含绝对路径。") }
    let parts = rel.split(separator: "/", omittingEmptySubsequences: false)
    if parts.isEmpty || parts.contains(where: { $0.isEmpty || $0 == "." || $0 == ".." }) {
        throw VaultError.message("保险箱内含越界路径。")
    }
}

func readExactly(_ handle: FileHandle, _ count: Int) throws -> Data {
    var data = Data()
    while data.count < count {
        guard let part = try handle.read(upToCount: count - data.count), !part.isEmpty else {
            throw VaultError.message("保险箱文件不完整。")
        }
        data.append(part)
    }
    return data
}

func randomBytes(_ count: Int) -> Data {
    var rng = SystemRandomNumberGenerator()
    var bytes = [UInt8]()
    bytes.reserveCapacity(count)
    for _ in 0..<count { bytes.append(UInt8.random(in: 0...255, using: &rng)) }
    return Data(bytes)
}

func le32(_ value: UInt32) -> Data {
    var v = value.littleEndian
    return withUnsafeBytes(of: &v) { Data($0) }
}

func le64(_ value: UInt64) -> Data {
    var v = value.littleEndian
    return withUnsafeBytes(of: &v) { Data($0) }
}

func be32(_ value: UInt32) -> Data {
    var v = value.bigEndian
    return withUnsafeBytes(of: &v) { Data($0) }
}

func readU32(_ bytes: [UInt8], _ offset: Int) -> UInt32 {
    return UInt32(bytes[offset])
        | (UInt32(bytes[offset + 1]) << 8)
        | (UInt32(bytes[offset + 2]) << 16)
        | (UInt32(bytes[offset + 3]) << 24)
}

func readU64(_ bytes: [UInt8], _ offset: Int) -> UInt64 {
    var value: UInt64 = 0
    for i in 0..<8 {
        value |= UInt64(bytes[offset + i]) << UInt64(8 * i)
    }
    return value
}

private func makeAAD(header: Data, index: Int, final: Bool) -> Data {
    var aad = header
    var idx = UInt64(index).bigEndian
    aad.append(withUnsafeBytes(of: &idx) { Data($0) })
    aad.append(final ? 1 : 0)
    return aad
}
