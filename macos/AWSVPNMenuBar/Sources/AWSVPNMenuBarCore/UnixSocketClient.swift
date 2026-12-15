import Darwin
import Foundation

public enum UnixSocketError: Error, LocalizedError, Sendable, Equatable {
    case socketPathTooLong(String)
    case socketCreationFailed(Int32)
    case connectFailed(path: String, errno: Int32, message: String)
    case writeFailed(Int32)
    case readFailed(Int32)
    case invalidHTTPResponse(String)
    case httpError(statusCode: Int, code: String?, message: String)
    case unexpectedEOF

    public var errorDescription: String? {
        switch self {
        case .socketPathTooLong(let p):
            return "Unix socket path is too long: \(p)"
        case .socketCreationFailed(let err):
            return "Failed to create Unix socket: \(String(cString: strerror(err)))"
        case .connectFailed(let path, _, let message):
            return "Cannot connect to daemon at \(path): \(message)"
        case .writeFailed(let err):
            return "Socket write failed: \(String(cString: strerror(err)))"
        case .readFailed(let err):
            return "Socket read failed: \(String(cString: strerror(err)))"
        case .invalidHTTPResponse(let detail):
            return "Invalid HTTP response from daemon: \(detail)"
        case .httpError(let status, let code, let message):
            if let code, !code.isEmpty {
                return "Daemon error (HTTP \(status), \(code)): \(message)"
            }
            return "Daemon error (HTTP \(status)): \(message)"
        case .unexpectedEOF:
            return "Daemon closed connection unexpectedly"
        }
    }
}

/// Splits raw byte chunks into newline-delimited UTF-8 JSON lines (`\n` or `\r\n`),
/// buffering incomplete trailing fragments across reads.
public struct NDJSONLineSplitter: Sendable {
    private var buffer = Data()

    public init() {}

    public mutating func append(_ chunk: Data) -> [Data] {
        guard !chunk.isEmpty else { return [] }
        buffer.append(chunk)
        var lines: [Data] = []
        let newline: UInt8 = 0x0A
        let cr: UInt8 = 0x0D

        while let nlIndex = buffer.firstIndex(of: newline) {
            var lineEnd = nlIndex
            if lineEnd > buffer.startIndex && buffer[buffer.index(before: lineEnd)] == cr {
                lineEnd = buffer.index(before: lineEnd)
            }
            let line = Data(buffer[buffer.startIndex..<lineEnd])
            buffer.removeSubrange(buffer.startIndex...nlIndex)
            if !line.isEmpty {
                lines.append(line)
            }
        }
        return lines
    }

    public mutating func finish() -> Data? {
        guard !buffer.isEmpty else { return nil }
        var remaining = buffer
        buffer.removeAll(keepingCapacity: false)
        if remaining.last == 0x0D {
            remaining.removeLast()
        }
        return remaining.isEmpty ? nil : remaining
    }
}

/// Incremental HTTP/1.1 chunked transfer-encoding decoder.
public struct HTTPChunkedDecoder: Sendable {
    private enum Phase: Sendable {
        case readingSizeLine
        case readingData(remaining: Int)
        case readingDataCRLF
        case readingTrailers
        case finished
    }

    private var phase: Phase = .readingSizeLine
    private var buffer = Data()

    public init() {}

    public var isFinished: Bool {
        if case .finished = phase { return true }
        return false
    }

    public mutating func decode(_ input: Data) throws -> Data {
        if !input.isEmpty {
            buffer.append(input)
        }
        var output = Data()

        loop: while true {
            switch phase {
            case .finished:
                break loop

            case .readingSizeLine:
                guard let crlfRange = buffer.range(of: Data([0x0D, 0x0A])) else {
                    break loop
                }
                let lineData = buffer[buffer.startIndex..<crlfRange.lowerBound]
                buffer.removeSubrange(buffer.startIndex..<crlfRange.upperBound)
                guard let lineStr = String(data: lineData, encoding: .ascii) else {
                    throw UnixSocketError.invalidHTTPResponse("non-ASCII chunk size header")
                }
                let sizeToken = lineStr.split(separator: ";", maxSplits: 1).first?
                    .trimmingCharacters(in: .whitespaces) ?? ""
                guard let chunkSize = Int(sizeToken, radix: 16), chunkSize >= 0 else {
                    throw UnixSocketError.invalidHTTPResponse("invalid chunk size '\(lineStr)'")
                }
                if chunkSize == 0 {
                    phase = .readingTrailers
                } else {
                    phase = .readingData(remaining: chunkSize)
                }

            case .readingData(let remaining):
                if buffer.isEmpty {
                    break loop
                }
                let take = min(remaining, buffer.count)
                let endIdx = buffer.index(buffer.startIndex, offsetBy: take)
                output.append(buffer[buffer.startIndex..<endIdx])
                buffer.removeSubrange(buffer.startIndex..<endIdx)
                if take == remaining {
                    phase = .readingDataCRLF
                } else {
                    phase = .readingData(remaining: remaining - take)
                }

            case .readingDataCRLF:
                guard buffer.count >= 2 else {
                    break loop
                }
                let b0 = buffer[buffer.startIndex]
                let b1 = buffer[buffer.index(after: buffer.startIndex)]
                guard b0 == 0x0D && b1 == 0x0A else {
                    throw UnixSocketError.invalidHTTPResponse("expected CRLF after chunk payload")
                }
                buffer.removeFirst(2)
                phase = .readingSizeLine

            case .readingTrailers:
                // Empty trailer ends immediately with \r\n; otherwise lines until empty \r\n.
                guard let crlfRange = buffer.range(of: Data([0x0D, 0x0A])) else {
                    break loop
                }
                if crlfRange.lowerBound == buffer.startIndex {
                    buffer.removeSubrange(buffer.startIndex..<crlfRange.upperBound)
                    phase = .finished
                    break loop
                } else {
                    buffer.removeSubrange(buffer.startIndex..<crlfRange.upperBound)
                }
            }
        }

        return output
    }
}

public struct HTTPResponseHead: Sendable, Equatable {
    public let statusCode: Int
    public let headers: [String: String]

    public var isChunked: Bool {
        headers["transfer-encoding"]?.lowercased().contains("chunked") ?? false
    }

    public var contentLength: Int? {
        guard let raw = headers["content-length"] else { return nil }
        return Int(raw.trimmingCharacters(in: .whitespaces))
    }

    public static func parse(from rawHeaderData: Data) throws -> HTTPResponseHead {
        guard let text = String(data: rawHeaderData, encoding: .utf8) ?? String(data: rawHeaderData, encoding: .isoLatin1) else {
            throw UnixSocketError.invalidHTTPResponse("unreadable header bytes")
        }
        let lines = text.components(separatedBy: "\r\n")
        guard let statusLine = lines.first, !statusLine.isEmpty else {
            throw UnixSocketError.invalidHTTPResponse("empty status line")
        }
        let parts = statusLine.split(separator: " ", maxSplits: 2, omittingEmptySubsequences: true)
        guard parts.count >= 2,
              parts[0].uppercased().hasPrefix("HTTP/"),
              let code = Int(parts[1])
        else {
            throw UnixSocketError.invalidHTTPResponse("malformed status line: \(statusLine)")
        }

        var headers: [String: String] = [:]
        for line in lines.dropFirst() {
            guard !line.isEmpty else { continue }
            guard let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            if let existing = headers[key] {
                headers[key] = "\(existing), \(val)"
            } else {
                headers[key] = val
            }
        }
        return HTTPResponseHead(statusCode: code, headers: headers)
    }
}

/// Thread-safe handle to close a POSIX file descriptor at most once (used for stream cancellation).
private final class CloseableFD: @unchecked Sendable {
    private let lock = NSLock()
    private var fd: Int32

    init(_ fd: Int32) {
        self.fd = fd
    }

    func current() -> Int32 {
        lock.lock()
        defer { lock.unlock() }
        return fd
    }

    func closeIfOpen() {
        lock.lock()
        let toClose = fd
        fd = -1
        lock.unlock()
        if toClose >= 0 {
            _ = Darwin.shutdown(toClose, SHUT_RDWR)
            _ = Darwin.close(toClose)
        }
    }

    deinit {
        closeIfOpen()
    }
}

/// Zero-dependency HTTP/1.1-over-Unix-Domain-Socket IPC client for `aws-vpn-cli`.
public final class UnixSocketClient: Sendable {
    public static let defaultSocketPath = "/var/run/aws-vpn-cli/daemon.sock"
    public static let envSocketPath = "AWS_VPN_CLI_SOCKET"

    public let socketPath: String
    public let requestTimeoutSeconds: Int

    public init(socketPath: String? = nil, requestTimeoutSeconds: Int = 15) {
        if let explicit = socketPath?.trimmingCharacters(in: .whitespacesAndNewlines), !explicit.isEmpty {
            self.socketPath = explicit
        } else if let env = ProcessInfo.processInfo.environment[Self.envSocketPath]?
            .trimmingCharacters(in: .whitespacesAndNewlines), !env.isEmpty
        {
            self.socketPath = env
        } else {
            self.socketPath = Self.defaultSocketPath
        }
        self.requestTimeoutSeconds = max(1, requestTimeoutSeconds)
    }

    // MARK: - Unary Endpoints

    public func health() async throws -> HealthResponse {
        let data = try await sendRequest(method: "GET", path: "/v1/health", body: nil)
        return try JSONDecoder().decode(HealthResponse.self, from: data)
    }

    public func status() async throws -> VPNStatus {
        let data = try await sendRequest(method: "GET", path: "/v1/status", body: nil)
        return try JSONDecoder().decode(VPNStatus.self, from: data)
    }

    public func connect(_ req: ConnectRequest) async throws -> ConnectResponse {
        let encoded = try JSONEncoder().encode(req)
        let data = try await sendRequest(method: "POST", path: "/v1/connect", body: encoded)
        return try JSONDecoder().decode(ConnectResponse.self, from: data)
    }

    public func submitAuth(_ req: AuthRequest) async throws {
        let encoded = try JSONEncoder().encode(req)
        _ = try await sendRequest(method: "POST", path: "/v1/auth", body: encoded)
    }

    public func disconnect() async throws -> VPNStatus {
        let data = try await sendRequest(method: "POST", path: "/v1/disconnect", body: nil)
        return try JSONDecoder().decode(VPNStatus.self, from: data)
    }

    // MARK: - Streaming Events with Bounded Backoff

    /// Streams `VPNStatus` snapshots from `GET /v1/events?format=ndjson&stats_interval=<interval>`.
    /// Automatically reconnects with bounded backoff (1s -> 2s -> 4s -> 5s) when the daemon is
    /// offline or restarts, emitting `VPNStatus.offline(...)` whenever the connection is unavailable.
    public func streamEvents(
        statsInterval: String = "2s",
        initialBackoff: TimeInterval = 1.0,
        maxBackoff: TimeInterval = 5.0
    ) -> AsyncStream<VPNStatus> {
        let path = "/v1/events?format=ndjson&stats_interval=\(statsInterval)"
        return AsyncStream { continuation in
            let worker = Task {
                var backoff = initialBackoff
                var lastWasOffline = false

                while !Task.isCancelled {
                    do {
                        let receivedAny = try await self.runSingleEventStream(path: path) { status in
                            continuation.yield(status)
                        }
                        if receivedAny {
                            backoff = initialBackoff
                            lastWasOffline = false
                        }
                        // Clean EOF (daemon restarted or shut down).
                        if !Task.isCancelled && !lastWasOffline {
                            lastWasOffline = true
                            continuation.yield(.offline(lastError: nil))
                        }
                    } catch {
                        if !Task.isCancelled {
                            if !lastWasOffline {
                                lastWasOffline = true
                                continuation.yield(.offline(lastError: nil))
                            }
                        }
                    }

                    if Task.isCancelled {
                        break
                    }
                    let delayNs = UInt64(max(0.05, backoff) * 1_000_000_000)
                    try? await Task.sleep(nanoseconds: delayNs)
                    backoff = min(maxBackoff, backoff * 2.0)
                }

                continuation.finish()
            }

            continuation.onTermination = { _ in
                worker.cancel()
            }
        }
    }

    // MARK: - Raw POSIX HTTP/1.1 Implementation

    private func sendRequest(method: String, path: String, body: Data?) async throws -> Data {
        try await withCheckedThrowingContinuation { continuation in
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let result = try self.sendRequestBlocking(method: method, path: path, body: body)
                    continuation.resume(returning: result)
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    private func sendRequestBlocking(method: String, path: String, body: Data?) throws -> Data {
        let fd = try openConnectedSocket(timeoutSeconds: requestTimeoutSeconds)
        defer { _ = Darwin.close(fd) }

        let reqData = buildHTTPRequest(method: method, path: path, body: body, keepAlive: false)
        try writeAll(fd: fd, data: reqData)

        let (head, initialBody) = try readResponseHead(fd: fd)

        var responseBody = Data()
        if head.isChunked {
            var chunkDecoder = HTTPChunkedDecoder()
            responseBody.append(try chunkDecoder.decode(initialBody))
            var tmp = [UInt8](repeating: 0, count: 8192)
            while !chunkDecoder.isFinished {
                let n = readChunk(fd: fd, buffer: &tmp)
                if n < 0 {
                    throw UnixSocketError.readFailed(errno)
                }
                if n == 0 {
                    break
                }
                responseBody.append(try chunkDecoder.decode(Data(tmp[0..<n])))
            }
        } else if let contentLength = head.contentLength {
            responseBody.append(initialBody)
            var tmp = [UInt8](repeating: 0, count: 8192)
            while responseBody.count < contentLength {
                let n = readChunk(fd: fd, buffer: &tmp)
                if n < 0 {
                    throw UnixSocketError.readFailed(errno)
                }
                if n == 0 {
                    break
                }
                responseBody.append(contentsOf: tmp[0..<n])
            }
            if responseBody.count > contentLength {
                responseBody = responseBody.prefix(contentLength)
            }
        } else {
            responseBody.append(initialBody)
            var tmp = [UInt8](repeating: 0, count: 8192)
            while true {
                let n = readChunk(fd: fd, buffer: &tmp)
                if n < 0 {
                    throw UnixSocketError.readFailed(errno)
                }
                if n == 0 {
                    break
                }
                responseBody.append(contentsOf: tmp[0..<n])
            }
        }

        guard (200..<300).contains(head.statusCode) else {
            throw decodeAPIError(statusCode: head.statusCode, body: responseBody)
        }
        return responseBody
    }

    private func runSingleEventStream(
        path: String,
        onStatus: @escaping @Sendable (VPNStatus) -> Void
    ) async throws -> Bool {
        let fd = try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Int32, Error>) in
            DispatchQueue.global(qos: .utility).async {
                do {
                    let opened = try self.openConnectedSocket(timeoutSeconds: nil)
                    cont.resume(returning: opened)
                } catch {
                    cont.resume(throwing: error)
                }
            }
        }

        let handle = CloseableFD(fd)

        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Bool, Error>) in
                DispatchQueue.global(qos: .utility).async {
                    defer { handle.closeIfOpen() }
                    var receivedAny = false
                    do {
                        let reqData = self.buildHTTPRequest(method: "GET", path: path, body: nil, keepAlive: false)
                        try self.writeAll(fd: fd, data: reqData)

                        let (head, initialBody) = try self.readResponseHead(fd: fd)
                        guard (200..<300).contains(head.statusCode) else {
                            throw self.decodeAPIError(statusCode: head.statusCode, body: initialBody)
                        }

                        var splitter = NDJSONLineSplitter()
                        var chunkDecoder = head.isChunked ? HTTPChunkedDecoder() : nil
                        let decoder = JSONDecoder()

                        func handlePayload(_ raw: Data) throws {
                            let decoded: Data
                            if chunkDecoder != nil {
                                decoded = try chunkDecoder!.decode(raw)
                            } else {
                                decoded = raw
                            }
                            for line in splitter.append(decoded) {
                                if let status = try? decoder.decode(VPNStatus.self, from: line) {
                                    receivedAny = true
                                    onStatus(status)
                                }
                            }
                        }

                        if !initialBody.isEmpty {
                            try handlePayload(initialBody)
                        }

                        var tmp = [UInt8](repeating: 0, count: 8192)
                        while handle.current() >= 0 {
                            if let cd = chunkDecoder, cd.isFinished {
                                break
                            }
                            let n = self.readChunk(fd: fd, buffer: &tmp)
                            if n < 0 {
                                let err = errno
                                if handle.current() < 0 {
                                    break
                                }
                                throw UnixSocketError.readFailed(err)
                            }
                            if n == 0 {
                                break
                            }
                            try handlePayload(Data(tmp[0..<n]))
                        }

                        if let tail = splitter.finish(),
                           let status = try? decoder.decode(VPNStatus.self, from: tail)
                        {
                            receivedAny = true
                            onStatus(status)
                        }
                        cont.resume(returning: receivedAny)
                    } catch {
                        if handle.current() < 0 {
                            cont.resume(returning: receivedAny)
                        } else {
                            cont.resume(throwing: error)
                        }
                    }
                }
            }
        } onCancel: {
            handle.closeIfOpen()
        }
    }

    private func openConnectedSocket(timeoutSeconds: Int?) throws -> Int32 {
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else {
            throw UnixSocketError.socketCreationFailed(errno)
        }

        // Prevent SIGPIPE if the daemon restarts mid-write.
        var noSigPipe: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        if let timeoutSeconds {
            var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
            _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        }

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = socketPath.utf8CString
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard pathBytes.count <= maxLen else {
            _ = Darwin.close(fd)
            throw UnixSocketError.socketPathTooLong(socketPath)
        }

        withUnsafeMutablePointer(to: &addr.sun_path.0) { dst in
            pathBytes.withUnsafeBufferPointer { src in
                guard let base = src.baseAddress else { return }
                memcpy(dst, base, src.count)
            }
        }

        let addrLen = socklen_t(MemoryLayout<sa_family_t>.size + MemoryLayout<UInt8>.size + pathBytes.count)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sockPtr in
                Darwin.connect(fd, sockPtr, addrLen)
            }
        }

        if rc != 0 {
            let err = errno
            _ = Darwin.close(fd)
            throw UnixSocketError.connectFailed(
                path: socketPath,
                errno: err,
                message: String(cString: strerror(err))
            )
        }

        return fd
    }

    private func buildHTTPRequest(method: String, path: String, body: Data?, keepAlive: Bool) -> Data {
        var header = "\(method) \(path) HTTP/1.1\r\n"
        header += "Host: localhost\r\n"
        header += "User-Agent: AWSVPNMenuBar/1.0\r\n"
        header += "Accept: application/json, application/x-ndjson\r\n"
        header += "Connection: \(keepAlive ? "keep-alive" : "close")\r\n"
        if let body {
            header += "Content-Type: application/json\r\n"
            header += "Content-Length: \(body.count)\r\n"
        }
        header += "\r\n"
        var out = Data(header.utf8)
        if let body {
            out.append(body)
        }
        return out
    }

    private func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var offset = 0
            while offset < data.count {
                let n = Darwin.write(fd, base.advanced(by: offset), data.count - offset)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw UnixSocketError.writeFailed(errno)
                }
                if n == 0 {
                    throw UnixSocketError.unexpectedEOF
                }
                offset += n
            }
        }
    }

    private func readChunk(fd: Int32, buffer: inout [UInt8]) -> Int {
        while true {
            let n = buffer.withUnsafeMutableBytes { rawBuf -> Int in
                guard let base = rawBuf.baseAddress else { return 0 }
                return Darwin.read(fd, base, rawBuf.count)
            }
            if n < 0 && errno == EINTR {
                continue
            }
            return n
        }
    }

    private func readResponseHead(fd: Int32) throws -> (HTTPResponseHead, Data) {
        let delimiter = Data([0x0D, 0x0A, 0x0D, 0x0A])
        let maxHeaderBytes = 64 * 1024
        var buf = Data()
        var tmp = [UInt8](repeating: 0, count: 4096)

        while true {
            if let range = buf.range(of: delimiter) {
                let headerData = Data(buf[buf.startIndex..<range.lowerBound])
                let remainder = Data(buf[range.upperBound..<buf.endIndex])
                let head = try HTTPResponseHead.parse(from: headerData)
                return (head, remainder)
            }
            if buf.count >= maxHeaderBytes {
                throw UnixSocketError.invalidHTTPResponse("HTTP response headers exceed 64 KiB")
            }
            let n = readChunk(fd: fd, buffer: &tmp)
            if n < 0 {
                throw UnixSocketError.readFailed(errno)
            }
            if n == 0 {
                throw UnixSocketError.unexpectedEOF
            }
            buf.append(contentsOf: tmp[0..<n])
        }
    }

    private func decodeAPIError(statusCode: Int, body: Data) -> UnixSocketError {
        if let payload = try? JSONDecoder().decode(APIErrorPayload.self, from: body),
           !payload.message.isEmpty || !payload.code.isEmpty
        {
            return .httpError(statusCode: statusCode, code: payload.code, message: payload.message)
        }
        let fallback = String(data: body, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines) ?? "HTTP \(statusCode)"
        return .httpError(
            statusCode: statusCode,
            code: nil,
            message: fallback.isEmpty ? "HTTP \(statusCode)" : fallback
        )
    }
}
