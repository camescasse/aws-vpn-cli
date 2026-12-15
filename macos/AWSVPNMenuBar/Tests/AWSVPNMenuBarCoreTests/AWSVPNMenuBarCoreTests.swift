import Darwin
import Foundation
import XCTest
@testable import AWSVPNMenuBarCore

final class AWSVPNMenuBarCoreTests: XCTestCase {

    // MARK: - VPNStatus JSON Decoding

    func testDecodeAllVPNStates() throws {
        let stateCases: [(String, VPNState, String)] = [
            ("disconnected", .disconnected, "shield"),
            ("connecting", .connecting, "shield.lefthalf.filled"),
            ("awaiting_auth", .awaitingAuth, "key.fill"),
            ("awaiting_credentials", .awaitingCredentials, "key.fill"),
            ("authenticating", .authenticating, "shield.lefthalf.filled"),
            ("configuring", .configuring, "shield.lefthalf.filled"),
            ("connected", .connected, "checkmark.shield.fill"),
            ("reconnecting", .reconnecting, "shield.lefthalf.filled"),
            ("disconnecting", .disconnecting, "shield.lefthalf.filled"),
        ]

        let decoder = JSONDecoder()
        for (raw, expectedState, expectedSymbol) in stateCases {
            let json = """
            {"seq":7,"timestamp":"2026-12-15T18:42:35.123456789Z","state":"\(raw)","rx_bytes":0,"tx_bytes":0}
            """
            let status = try decoder.decode(VPNStatus.self, from: Data(json.utf8))
            XCTAssertEqual(status.seq, 7)
            XCTAssertEqual(status.state, expectedState)
            XCTAssertEqual(status.menuBarSymbol, expectedSymbol)
            XCTAssertNotNil(status.timestamp)
        }
    }

    func testDecodeConnectedSplitAndFullPayloads() throws {
        let json = """
        {
          "seq": 42,
          "timestamp": "2026-12-15T18:45:10.987654Z",
          "session_id": "sess-abc123",
          "state": "connected",
          "profile": "manta",
          "auth_mode": "saml",
          "server_ip": "35.160.174.244",
          "server_port": 443,
          "proto": "udp",
          "tun_iface": "utun7",
          "tunnel_ip": "10.120.4.18",
          "tunnel_ipv6": "fd00::42",
          "tunnel_mode": "full",
          "routes": ["10.0.0.0/8", "172.16.0.0/12"],
          "dns_servers": ["10.120.0.2", "1.1.1.1"],
          "dns_domains": ["corp.internal", "aws.local"],
          "banners": ["Welcome to Manta VPN"],
          "connected_since": "2026-12-15T18:40:00Z",
          "rx_bytes": 1572864,
          "tx_bytes": 262144
        }
        """
        let status = try JSONDecoder().decode(VPNStatus.self, from: Data(json.utf8))
        XCTAssertEqual(status.seq, 42)
        XCTAssertEqual(status.sessionID, "sess-abc123")
        XCTAssertEqual(status.state, .connected)
        XCTAssertEqual(status.profile, "manta")
        XCTAssertEqual(status.authMode, "saml")
        XCTAssertEqual(status.serverIP, "35.160.174.244")
        XCTAssertEqual(status.serverPort, 443)
        XCTAssertEqual(status.proto, "udp")
        XCTAssertEqual(status.formattedServerEndpoint, "35.160.174.244:443 (udp)")
        XCTAssertEqual(status.tunIface, "utun7")
        XCTAssertEqual(status.tunnelIP, "10.120.4.18")
        XCTAssertEqual(status.tunnelIPv6, "fd00::42")
        XCTAssertEqual(status.tunnelMode, "full")
        XCTAssertEqual(status.menuBarSymbol, "lock.shield.fill")
        XCTAssertEqual(status.routes, ["10.0.0.0/8", "172.16.0.0/12"])
        XCTAssertEqual(status.dnsServers, ["10.120.0.2", "1.1.1.1"])
        XCTAssertEqual(status.dnsDomains, ["corp.internal", "aws.local"])
        XCTAssertEqual(status.banners, ["Welcome to Manta VPN"])
        XCTAssertNotNil(status.connectedSince)
        XCTAssertEqual(status.rxBytes, 1_572_864)
        XCTAssertEqual(status.txBytes, 262_144)

        var split = status
        split.tunnelMode = "split"
        XCTAssertEqual(split.menuBarSymbol, "checkmark.shield.fill")
    }

    func testDecodeAwaitingAuthAndCredentialsAndError() throws {
        let authJSON = """
        {
          "seq": 3,
          "session_id": "sess-1",
          "state": "awaiting_auth",
          "profile": "manta",
          "auth_url": "https://portal.sso.us-east-1.amazonaws.com/saml/assertion/abc",
          "rx_bytes": 0,
          "tx_bytes": 0
        }
        """
        let authStatus = try JSONDecoder().decode(VPNStatus.self, from: Data(authJSON.utf8))
        XCTAssertEqual(authStatus.state, .awaitingAuth)
        XCTAssertEqual(
            authStatus.authDedupeKey,
            "sess-1|https://portal.sso.us-east-1.amazonaws.com/saml/assertion/abc"
        )

        let credJSON = """
        {
          "seq": 4,
          "session_id": "sess-2",
          "state": "awaiting_credentials",
          "challenge_prompt": "Enter MFA Code",
          "challenge_echo": true,
          "rx_bytes": 0,
          "tx_bytes": 0
        }
        """
        let credStatus = try JSONDecoder().decode(VPNStatus.self, from: Data(credJSON.utf8))
        XCTAssertEqual(credStatus.state, .awaitingCredentials)
        XCTAssertEqual(credStatus.challengePrompt, "Enter MFA Code")
        XCTAssertTrue(credStatus.challengeEcho)

        let errJSON = """
        {
          "seq": 5,
          "state": "disconnected",
          "last_error": "SAML authentication timed out",
          "rx_bytes": 0,
          "tx_bytes": 0
        }
        """
        let errStatus = try JSONDecoder().decode(VPNStatus.self, from: Data(errJSON.utf8))
        XCTAssertEqual(errStatus.state, .disconnected)
        XCTAssertEqual(errStatus.lastError, "SAML authentication timed out")
    }

    // MARK: - Formatters

    func testFormatBytes() {
        XCTAssertEqual(VPNFormatters.formatBytes(0), "0 B")
        XCTAssertEqual(VPNFormatters.formatBytes(512), "512 B")
        XCTAssertEqual(VPNFormatters.formatBytes(1024), "1.00 KiB")
        XCTAssertEqual(VPNFormatters.formatBytes(15 * 1024), "15.0 KiB")
        XCTAssertEqual(VPNFormatters.formatBytes(250 * 1024), "250 KiB")
        XCTAssertEqual(VPNFormatters.formatBytes(1_572_864), "1.50 MiB")
        XCTAssertEqual(VPNFormatters.formatBytes(2_684_354_560), "2.50 GiB")
    }

    func testFormatDuration() {
        XCTAssertEqual(VPNFormatters.formatDuration(-5), "0s")
        XCTAssertEqual(VPNFormatters.formatDuration(0), "0s")
        XCTAssertEqual(VPNFormatters.formatDuration(42), "42s")
        XCTAssertEqual(VPNFormatters.formatDuration(192), "3m 12s")
        XCTAssertEqual(VPNFormatters.formatDuration(3905), "1h 05m")
        XCTAssertEqual(VPNFormatters.formatDuration(2 * 86_400 + 3 * 3_600 + 120), "2d 3h")
    }

    // MARK: - NDJSON Line Splitter

    func testNDJSONLineSplitterAcrossFragments() {
        var splitter = NDJSONLineSplitter()
        XCTAssertEqual(splitter.append(Data("{\"seq\":1".utf8)), [])
        let batch1 = splitter.append(Data(",\"state\":\"disconnected\"}\n{\"seq\":2,\"state\":\"con".utf8))
        XCTAssertEqual(batch1.count, 1)
        XCTAssertEqual(String(data: batch1[0], encoding: .utf8), "{\"seq\":1,\"state\":\"disconnected\"}")

        let batch2 = splitter.append(Data("nected\"}\r\n\r\n{\"seq\":3}".utf8))
        XCTAssertEqual(batch2.count, 1)
        XCTAssertEqual(String(data: batch2[0], encoding: .utf8), "{\"seq\":2,\"state\":\"connected\"}")

        let tail = splitter.finish()
        XCTAssertEqual(tail.flatMap { String(data: $0, encoding: .utf8) }, "{\"seq\":3}")
        XCTAssertNil(splitter.finish())
    }

    // MARK: - HTTP Chunked Transfer Decoder

    func testHTTPChunkedDecoderFragmentedInput() throws {
        let payload1 = "{\"seq\":1}\n"
        let payload2 = "{\"seq\":2,\"state\":\"connected\"}\n"
        let wire = String(format: "%x;ext=1\r\n%@\r\n%x\r\n%@\r\n0\r\nX-Trailer: ok\r\n\r\n",
                          payload1.utf8.count, payload1,
                          payload2.utf8.count, payload2)

        var decoder = HTTPChunkedDecoder()
        var reconstructed = Data()
        // Feed 3 bytes at a time to stress state transitions.
        let bytes = Array(wire.utf8)
        var i = 0
        while i < bytes.count {
            let end = min(i + 3, bytes.count)
            reconstructed.append(try decoder.decode(Data(bytes[i..<end])))
            i = end
        }
        XCTAssertTrue(decoder.isFinished)
        XCTAssertEqual(String(data: reconstructed, encoding: .utf8), payload1 + payload2)
    }

    // MARK: - ProfileStore

    func testProfileStoreDiscoveryConfigAndInlining() throws {
        let tmpDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("awsvpn-menubar-test-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: tmpDir) }

        let vpnDir = tmpDir.appendingPathComponent("vpn", isDirectory: true)
        try FileManager.default.createDirectory(at: vpnDir, withIntermediateDirectories: true)

        try "-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n"
            .write(to: vpnDir.appendingPathComponent("ca.crt"), atomically: true, encoding: .utf8)

        let ovpn = """
        client
        dev tun
        proto udp
        remote example.amazonaws.com 443
        ca ca.crt
        """
        try ovpn.write(to: vpnDir.appendingPathComponent("zeta.ovpn"), atomically: true, encoding: .utf8)
        try "client\n".write(to: vpnDir.appendingPathComponent("alpha.OVPN"), atomically: true, encoding: .utf8)
        try "ignore".write(to: vpnDir.appendingPathComponent("notes.txt"), atomically: true, encoding: .utf8)

        let cfgURL = tmpDir.appendingPathComponent("config.json")
        let cfgJSON = """
        {
          "profiles": {
            "zeta": {
              "dns_domains": ["corp.internal"],
              "no_dns": false,
              "saml_port": 35002,
              "timeout_sec": 90
            }
          }
        }
        """
        try cfgJSON.write(to: cfgURL, atomically: true, encoding: .utf8)

        let store = ProfileStore(profilesDir: vpnDir, configPath: cfgURL)
        let profiles = store.listProfiles()
        XCTAssertEqual(profiles.map(\.name), ["alpha", "zeta"])
        XCTAssertNil(profiles[0].config)
        XCTAssertEqual(profiles[1].config?.dnsDomains, ["corp.internal"])
        XCTAssertEqual(profiles[1].config?.samlPort, 35002)
        XCTAssertEqual(profiles[1].config?.timeoutSec, 90)
        XCTAssertEqual(profiles[1].metadata?.remoteHost, "example.amazonaws.com")
        XCTAssertEqual(profiles[1].metadata?.remotePort, 443)
        XCTAssertEqual(profiles[1].metadata?.proto, "udp")
        XCTAssertNil(profiles[1].metadata?.authMode)
        XCTAssertEqual(profiles[1].subtitle, "corp.internal")
        XCTAssertNil(profiles[0].subtitle)

        let inlined = try store.inlineOVPNConfig(at: vpnDir.appendingPathComponent("zeta.ovpn"))
        XCTAssertTrue(inlined.contains("<ca>"))
        XCTAssertTrue(inlined.contains("FAKECA"))
        XCTAssertTrue(inlined.contains("</ca>"))
    }

    // MARK: - Live Unix Domain Socket IPC Round-Trip

    func testUnixSocketClientStatusAndChunkedEvents() async throws {
        // Keep path short for macOS 104-byte sun_path limit.
        let sockPath = "/tmp/awsvpn-mb-\(Int.random(in: 10000...99999)).sock"
        defer { unlink(sockPath) }

        let serverFD = try bindMockUnixServer(at: sockPath)
        defer { Darwin.close(serverFD) }

        // Background mock server handles 2 connections: GET /v1/status and GET /v1/events.
        let serverThread = DispatchQueue(label: "mock-ipc-server")
        serverThread.async {
            for _ in 0..<2 {
                let connFD = Darwin.accept(serverFD, nil, nil)
                if connFD < 0 { break }
                defer { Darwin.close(connFD) }

                var reqBuf = [UInt8](repeating: 0, count: 4096)
                let n = Darwin.read(connFD, &reqBuf, reqBuf.count)
                guard n > 0 else { continue }
                let reqStr = String(bytes: reqBuf[0..<n], encoding: .utf8) ?? ""

                if reqStr.hasPrefix("GET /v1/status ") {
                    let body = "{\"seq\":1,\"state\":\"disconnected\",\"rx_bytes\":0,\"tx_bytes\":0}\n"
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: \(body.utf8.count)\r\nConnection: close\r\n\r\n\(body)"
                    _ = resp.withCString { Darwin.write(connFD, $0, strlen($0)) }
                } else if reqStr.hasPrefix("GET /v1/events") {
                    let line1 = "{\"seq\":10,\"state\":\"connecting\",\"profile\":\"manta\",\"rx_bytes\":0,\"tx_bytes\":0}\n"
                    let line2 = "{\"seq\":11,\"state\":\"connected\",\"profile\":\"manta\",\"tunnel_ip\":\"10.0.0.2\",\"tunnel_mode\":\"split\",\"rx_bytes\":1024,\"tx_bytes\":512}\n"
                    let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\n\r\n"
                        + String(format: "%x\r\n%@\r\n", line1.utf8.count, line1)
                        + String(format: "%x\r\n%@\r\n0\r\n\r\n", line2.utf8.count, line2)
                    _ = resp.withCString { Darwin.write(connFD, $0, strlen($0)) }
                }
            }
        }

        let client = UnixSocketClient(socketPath: sockPath, requestTimeoutSeconds: 5)
        let st = try await client.status()
        XCTAssertEqual(st.seq, 1)
        XCTAssertEqual(st.state, .disconnected)

        var received: [VPNStatus] = []
        let stream = client.streamEvents(statsInterval: "2s", initialBackoff: 0.1, maxBackoff: 0.2)
        for await ev in stream {
            received.append(ev)
            if received.count == 3 {
                // connecting, connected, then offline on EOF
                break
            }
        }

        XCTAssertEqual(received.count, 3)
        XCTAssertEqual(received[0].state, .connecting)
        XCTAssertEqual(received[0].profile, "manta")
        XCTAssertEqual(received[1].state, .connected)
        XCTAssertEqual(received[1].tunnelIP, "10.0.0.2")
        XCTAssertEqual(received[1].rxBytes, 1024)
        XCTAssertEqual(received[2].state, .offline)
    }

    private func bindMockUnixServer(at path: String) throws -> Int32 {
        unlink(path)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        XCTAssertGreaterThanOrEqual(fd, 0)

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = path.utf8CString
        _ = withUnsafeMutablePointer(to: &addr.sun_path.0) { dst in
            bytes.withUnsafeBufferPointer { src in
                memcpy(dst, src.baseAddress!, src.count)
            }
        }
        let len = socklen_t(MemoryLayout<sa_family_t>.size + MemoryLayout<UInt8>.size + bytes.count)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, len) }
        }
        XCTAssertEqual(rc, 0, "bind failed: \(errno)")
        XCTAssertEqual(Darwin.listen(fd, 5), 0)
        return fd
    }
}
