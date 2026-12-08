import Crypto
import Foundation
import Testing
import Soil
@testable import SoilAuthentication
import SoilSecurity

/// The test vectors of `docs/Authentication.md`, which other implementations can use to check compatibility
@Suite("Test vectors")
struct TestVectorTests {

    private let key = Data(0x00..<0x20)

    private let clientNonce = Data(0x20..<0x40)

    private let serverNonce = Data(0x40..<0x60)

    private let signingSeed = Data(0x60..<0x80)

    @Test("Shared key proofs")
    func sharedKey() {
        let clientData = proofData("SOIL-shared-key", "sensor", "server", .data(clientNonce), .data(serverNonce))
        let serverData = proofData("SOIL-shared-key", "server", "sensor", .data(serverNonce), .data(clientNonce))
        #expect(clientData == hex("""
            06000000000000000503000000000000000f534f494c2d7368617265642d6b657903000000000000000673656e736f72\
            030000000000000006736572766572040000000000000020202122232425262728292a2b2c2d2e2f303132333435363738\
            393a3b3c3d3e3f040000000000000020404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f
            """))
        #expect(serverData == hex("""
            06000000000000000503000000000000000f534f494c2d7368617265642d6b6579030000000000000006736572766572\
            03000000000000000673656e736f72040000000000000020404142434445464748494a4b4c4d4e4f505152535455565758\
            595a5b5c5d5e5f040000000000000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
            """))
        let hmac = HMACKey(data: key)
        #expect(hmac.sign(clientData) == hex("956b8fb243b68ab75e3fa84c3c10699ca726f9226616bdbbf94f3c39a852bb0d"))
        #expect(hmac.sign(serverData) == hex("e9d2447df53aad4a91db181a36f605528142146a93164c3a389d041b29cef589"))
    }

    @Test("Signature proofs")
    func signature() throws {
        let privateKey = try Curve25519.Signing.PrivateKey(rawRepresentation: signingSeed)
        let publicKey = privateKey.publicKey
        #expect(publicKey.rawRepresentation == hex("174553b456dddfc6908ecab1c101fe6ab21e2baa0617795b7d43a63482993fd5"))

        let mutual = proofData("SOIL-signature", "sensor", "server", .data(serverNonce), .data(clientNonce))
        #expect(mutual == hex("""
            06000000000000000503000000000000000e534f494c2d7369676e617475726503000000000000000673656e736f72\
            030000000000000006736572766572040000000000000020404142434445464748494a4b4c4d4e4f5051525354555657\
            58595a5b5c5d5e5f040000000000000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f
            """))
        #expect(publicKey.verify(hex("""
            623687a81659f14ed00052c8b3f4000f2a5120943ee5e064157c99875a80fedc\
            1b3fcece23315d3e6252eae803b9ea9925d625ba6e181e235399f1571dc6ee01
            """), for: mutual))

        let oneWay = proofData("SOIL-signature", "sensor", .null, .data(serverNonce), .null)
        #expect(oneWay == hex("""
            06000000000000000503000000000000000e534f494c2d7369676e617475726503000000000000000673656e736f7200\
            040000000000000020404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f00
            """))
        #expect(publicKey.verify(hex("""
            775bccf2b54ca117599f4fa17480f911b0fe1473d23e7c9826acb3fa6f7e2c69\
            c4170cb00f6ef4e297d9dc995716a5e54101c026595582dbd0a2e735538dd304
            """), for: oneWay))
    }

    private let channelBinding = Data(0x80..<0xA0)

    @Test("Shared key proofs with a channel binding")
    func boundSharedKey() {
        let clientData = proofData("SOIL-shared-key", "sensor", "server", .data(clientNonce), .data(serverNonce), channelBinding: channelBinding)
        let serverData = proofData("SOIL-shared-key", "server", "sensor", .data(serverNonce), .data(clientNonce), channelBinding: channelBinding)
        #expect(clientData == hex("""
            06000000000000000603000000000000000f534f494c2d7368617265642d6b657903000000000000000673656e736f72\
            030000000000000006736572766572040000000000000020202122232425262728292a2b2c2d2e2f303132333435363738\
            393a3b3c3d3e3f040000000000000020404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f\
            040000000000000020808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
            """))
        let hmac = HMACKey(data: key)
        #expect(hmac.sign(clientData) == hex("6cea51cbd617f40ad999e55ad4973f5d6dec6acbbfddb05172e3c24431f8b274"))
        #expect(hmac.sign(serverData) == hex("43b0e9b3c9fa79817239668dcc1df87dadacfe984d893a8d86b31416462e7779"))
    }

    @Test("Signature proofs with a channel binding")
    func boundSignature() throws {
        let publicKey = try Curve25519.Signing.PrivateKey(rawRepresentation: signingSeed).publicKey
        let mutual = proofData("SOIL-signature", "sensor", "server", .data(serverNonce), .data(clientNonce), channelBinding: channelBinding)
        #expect(mutual == hex("""
            06000000000000000603000000000000000e534f494c2d7369676e617475726503000000000000000673656e736f72\
            030000000000000006736572766572040000000000000020404142434445464748494a4b4c4d4e4f5051525354555657\
            58595a5b5c5d5e5f040000000000000020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f\
            040000000000000020808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f
            """))
        #expect(publicKey.verify(hex("""
            2431ec203d2985f465267c97ba37ec4e4227b1b507259b8676f182cb451f9fb9\
            b4be3def40ab14c8f8d258626eafd1cb0a1b0ea55c2aaaf267cf2e509d0ec400
            """), for: mutual))
    }

    @Test("Proof data example")
    func proofDataExample() {
        #expect(proofData("L", "a", .null) == hex("0600000000000000030300000000000000014c0300000000000000016100"))
        let binding = Data([1, 2])
        #expect(proofData("L", "a", channelBinding: binding) == CanonicalEncoding.encode(.list(["L", "a", .data(binding)])))
    }

    private func hex(_ string: String) -> Data {
        let digits = Array(string.utf8)
        return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(String(decoding: digits[$0...$0 + 1], as: UTF8.self), radix: 16)! })
    }
}
