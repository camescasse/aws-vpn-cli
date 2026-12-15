import Foundation
import XCTest
@testable import AWSVPNMenuBarCore

final class OVPNProfileMetadataTests: XCTestCase {
    private let awsHost = "cvpn-endpoint-0f3d26f0b43dd1c7e.prod.clientvpn.us-west-2.amazonaws.com"

    private let certBlock = """
    <cert>
    -----BEGIN CERTIFICATE-----
    FAKECERT
    -----END CERTIFICATE-----
    </cert>
    <key>
    -----BEGIN PRIVATE KEY-----
    FAKEKEY
    -----END PRIVATE KEY-----
    </key>
    """

    func testSAMLProfileAgreesWithTheCLISummary() {
        // The directives are the same as in a real AWS Client VPN SAML profile.
        let raw = """
        client
        dev tun
        proto udp
        remote \(awsHost) 443
        remote-random-hostname
        resolv-retry infinite
        nobind
        remote-cert-tls server
        cipher AES-256-GCM
        verb 3
        <ca>
        -----BEGIN CERTIFICATE-----
        FAKECA
        -----END CERTIFICATE-----

        </ca>

        auth-user-pass
        auth-federate
        auth-retry interact
        auth-nocache
        reneg-sec 0
        """
        let meta = OVPNProfileMetadata.parse(raw)
        XCTAssertEqual(meta.authMode, .saml)
        XCTAssertEqual(meta.authMode?.rawValue, "saml")
        XCTAssertEqual(meta.remoteHost, awsHost)
        XCTAssertEqual(meta.remotePort, 443)
        XCTAssertEqual(meta.proto, "udp")
        XCTAssertEqual(meta.awsRegion, "us-west-2")
    }

    func testAuthModeMatrix() {
        let base = "client\nremote vpn.example.com 1194\n"
        XCTAssertEqual(OVPNProfileMetadata.parse(base + "auth-user-pass\n").authMode, .userPass)
        XCTAssertEqual(OVPNProfileMetadata.parse(base + "auth-federate\n").authMode, .saml)
        XCTAssertEqual(OVPNProfileMetadata.parse(base + certBlock).authMode, .mutualTLS)
        XCTAssertEqual(OVPNProfileMetadata.parse(base + certBlock + "\nauth-federate\n").authMode, .mutualTLSSAML)
        XCTAssertEqual(OVPNProfileMetadata.parse(base + certBlock + "\nauth-user-pass\n").authMode, .mutualTLSUserPass)
        XCTAssertNil(OVPNProfileMetadata.parse(base).authMode)

        // The raw values are the wire values of the Go `ovpn.AuthMode` type.
        XCTAssertEqual(
            VPNAuthMode.allCases.map(\.rawValue),
            ["saml", "user-pass", "mutual-tls", "mutual-tls+saml", "mutual-tls+user-pass"]
        )
        XCTAssertEqual(Set(VPNAuthMode.allCases.map(\.displayName)).count, VPNAuthMode.allCases.count)
    }

    func testMutualTLSNeedsCertificateAndKey() {
        let certOnly = """
        remote vpn.example.com
        <cert>
        FAKECERT
        </cert>
        """
        XCTAssertNil(OVPNProfileMetadata.parse(certOnly).authMode)

        let emptyBlocks = "remote vpn.example.com\n<cert>\n</cert>\n<key>\n\n</key>\n"
        XCTAssertNil(OVPNProfileMetadata.parse(emptyBlocks).authMode)

        // The CLI inlines external files, thus a file reference counts.
        let external = "remote vpn.example.com\ncert client.crt\nkey \"my key.pem\"\n"
        XCTAssertEqual(OVPNProfileMetadata.parse(external).authMode, .mutualTLS)
    }

    func testDirectivesInInlineBlocksAndCommentsAreIgnored() {
        let raw = """
        # auth-federate
        ; auth-user-pass
        remote vpn.example.com 443 tcp # primary
        <ca>
        auth-federate
        remote evil.example.com 1
        </ca>
        \(certBlock)
        """
        let meta = OVPNProfileMetadata.parse(raw)
        XCTAssertEqual(meta.authMode, .mutualTLS)
        XCTAssertEqual(meta.remoteHost, "vpn.example.com")
        XCTAssertEqual(meta.remotePort, 443)
        XCTAssertEqual(meta.proto, "tcp")
    }

    func testRemotePortAndProtoDefaults() {
        let defaults = OVPNProfileMetadata.parse("remote vpn.example.com\nauth-user-pass\n")
        XCTAssertEqual(defaults.remotePort, 1194)
        XCTAssertEqual(defaults.proto, "udp")

        let portDirective = OVPNProfileMetadata.parse("port 8443\nproto tcp-client\nremote vpn.example.com\n")
        XCTAssertEqual(portDirective.remotePort, 8443)
        XCTAssertEqual(portDirective.proto, "tcp")

        // The directive order does not change the result.
        let lateDirectives = OVPNProfileMetadata.parse("remote vpn.example.com\nrport 8443\nproto udp6\n")
        XCTAssertEqual(lateDirectives.remotePort, 8443)
        XCTAssertEqual(lateDirectives.proto, "udp")

        // Only the first remote is shown. Its own protocol has priority.
        let twoRemotes = OVPNProfileMetadata.parse("proto udp\nremote a.example.com 443 tcp4\nremote b.example.com 1194\n")
        XCTAssertEqual(twoRemotes.remoteHost, "a.example.com")
        XCTAssertEqual(twoRemotes.remotePort, 443)
        XCTAssertEqual(twoRemotes.proto, "tcp")

        let noRemote = OVPNProfileMetadata.parse("client\nauth-federate\n")
        XCTAssertNil(noRemote.remoteHost)
        XCTAssertNil(noRemote.remotePort)
        XCTAssertNil(noRemote.proto)
    }

    func testAWSRegion() {
        func region(_ host: String?) -> String? {
            OVPNProfileMetadata(remoteHost: host).awsRegion
        }
        XCTAssertEqual(region(awsHost), "us-west-2")
        XCTAssertEqual(region("random.cvpn-endpoint-0abc.prod.clientvpn.eu-central-1.amazonaws.com"), "eu-central-1")
        XCTAssertEqual(region("CVPN-ENDPOINT-0ABC.PROD.CLIENTVPN.AP-SOUTHEAST-2.AMAZONAWS.COM"), "ap-southeast-2")
        XCTAssertEqual(region("cvpn-endpoint-0abc.prod.clientvpn.us-gov-west-1.amazonaws.com"), "us-gov-west-1")
        XCTAssertNil(region("vpn.example.com"))
        XCTAssertNil(region("clientvpn.amazonaws.com"))
        XCTAssertNil(region("x.clientvpn.notaregion.amazonaws.com"))
        XCTAssertNil(region("x.clientvpn.us-west-2.example.com"))
        XCTAssertNil(region(nil))
    }

    func testTokenizerAgreesWithTheGoParser() {
        XCTAssertEqual(OVPNTokenizer.split("remote  host\t443"), ["remote", "host", "443"])
        XCTAssertEqual(OVPNTokenizer.split("ca \"my ca.crt\""), ["ca", "my ca.crt"])
        XCTAssertEqual(OVPNTokenizer.split("ca 'single quoted.crt'"), ["ca", "single quoted.crt"])
        XCTAssertEqual(OVPNTokenizer.split("key \"\""), ["key", ""])
        XCTAssertEqual(OVPNTokenizer.split("verb 3 # comment"), ["verb", "3"])
        XCTAssertEqual(OVPNTokenizer.split("verb 3 ; comment"), ["verb", "3"])
        // A comment character in a token is part of the token.
        XCTAssertEqual(OVPNTokenizer.split("ca file#1.crt"), ["ca", "file#1.crt"])
        XCTAssertEqual(OVPNTokenizer.split("ca my\\ ca.crt"), ["ca", "my ca.crt"])
        XCTAssertEqual(OVPNTokenizer.split("ca \"a \\\"b\\\".crt\""), ["ca", "a \"b\".crt"])
        XCTAssertEqual(OVPNTokenizer.split("   "), [])
        XCTAssertEqual(OVPNTokenizer.split("# only a comment"), [])
    }

    func testProfileSubtitle() {
        let saml = OVPNProfileMetadata(authMode: .saml, remoteHost: awsHost)

        XCTAssertEqual(VPNProfile(name: "a", path: "/a.ovpn", metadata: saml).subtitle, "SSO · us-west-2")
        XCTAssertEqual(
            VPNProfile(
                name: "a",
                path: "/a.ovpn",
                config: ProfileConfig(dnsDomains: ["corp.internal", "", "aws.internal"]),
                metadata: saml
            ).subtitle,
            "SSO · us-west-2 · corp.internal, aws.internal"
        )
        // `no_dns` has priority over the configured domains.
        XCTAssertEqual(
            VPNProfile(
                name: "a",
                path: "/a.ovpn",
                config: ProfileConfig(dnsDomains: ["corp.internal"], noDNS: true),
                metadata: OVPNProfileMetadata(authMode: .mutualTLS, remoteHost: "vpn.example.com")
            ).subtitle,
            "Certificate · DNS disabled"
        )
        XCTAssertNil(VPNProfile(name: "a", path: "/a.ovpn").subtitle)
        XCTAssertNil(VPNProfile(name: "a", path: "/a.ovpn", config: ProfileConfig(dnsDomains: [])).subtitle)
    }

    func testListProfilesReadsMetadataFromDisk() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("awsvpn-menubar-meta-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        try "client\nproto tcp\nremote \(awsHost) 443\nauth-federate\n"
            .write(to: dir.appendingPathComponent("sso.ovpn"), atomically: true, encoding: .utf8)
        // A file that is not UTF-8 text gives a profile without metadata.
        try Data([0xFF, 0xFE, 0x00, 0xD8]).write(to: dir.appendingPathComponent("binary.ovpn"))

        let store = ProfileStore(profilesDir: dir, configPath: dir.appendingPathComponent("missing.json"))
        let profiles = store.listProfiles()
        XCTAssertEqual(profiles.map(\.name), ["binary", "sso"])
        XCTAssertNil(profiles[0].metadata)
        XCTAssertEqual(profiles[1].metadata?.authMode, .saml)
        XCTAssertEqual(profiles[1].metadata?.proto, "tcp")
        XCTAssertEqual(profiles[1].subtitle, "SSO · us-west-2")
    }
}
