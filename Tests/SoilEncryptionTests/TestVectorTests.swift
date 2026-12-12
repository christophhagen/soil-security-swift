import Crypto
import Foundation
import Testing
import Soil
import SoilSecurity
@testable import SoilEncryption

/// The test vectors of `docs/Encryption.md`, which other implementations can use to check compatibility
@Suite("Encryption test vectors")
struct EncryptionTestVectorTests {

    /// The X25519 key pair of Alice from RFC 7748, section 6.1
    private let alicePrivateKey = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")

    private let alicePublicKey = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")

    /// The X25519 key pair of Bob from RFC 7748, section 6.1
    private let bobPrivateKey = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")

    private let bobPublicKey = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

    /// The X25519 result of both key pairs
    private let x25519Secret = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    /// The key of the shared key encryption
    private let sharedKey = Data(0x00..<0x20)

    private let payload = Data("SOIL".utf8)

    /// The expected outputs for one secret
    private struct Expected {
        let firstKey: String
        let firstNonce: String
        let secondKey: String
        let secondNonce: String
        let binding: String
        /// The frames sent by the first side: ChaCha20-Poly1305 with counter 0 (empty) and 1 (`SOIL`), then AES-256-GCM
        let firstFrames: [String]
        /// The frames sent by the second side, in the same order
        let secondFrames: [String]
        let firstCloseKey: String
        let secondCloseKey: String
        /// The close frames sent by the first side with counter 2: ChaCha20-Poly1305, then AES-256-GCM
        let firstCloseFrames: [String]
        /// The close frames sent by the second side, in the same order
        let secondCloseFrames: [String]
    }

    private let keyExchange = Expected(
        firstKey: "730f400028c69f2ced14d18b33a4bb5860e2f5477f28ab52fa05edd6a0b41038",
        firstNonce: "ea0cb129ae8d7add6c587b02",
        secondKey: "e0931c4cc85625391f0b218a12b5f06b8529166f4b2491ff8ec1f34e636651cc",
        secondNonce: "b4303047711d1ab9839caa73",
        binding: "f1d6087120b6fa62fc57eac783fe6c337e1617f7d095bb38f1b3244f38f0a196",
        firstFrames: [
            "684e2ad68fc667553e492395e1bd479d",
            "540bb634c6fca79dab9140aacbfa228aae286c92",
            "b4c11997ca58ff8bd574699cdb2e0d86",
            "bc7036a5d67f739ca245947f8c85aa3df29fac7a",
        ],
        secondFrames: [
            "d66b42a1a5e0bbfdfaf5512234a7d1da",
            "28981109d01c19831764a41b4fcc92891f42c359",
            "b176e09482c80fb32d5ee42ae17aacb6",
            "d07699641782f5b8a41d1d9c4af56ff4c78a5e03",
        ],
        firstCloseKey: "a054e63e1f0bb61b806cc25cf2afb045ee402a1136b2fe4a1709d0f66852218f",
        secondCloseKey: "3b74691db70349169c4b58cfaca9f156d57a3c821667e3a5730f89ae603c01ff",
        firstCloseFrames: ["3509a453425e6bbe22991205d1abb73b", "c2542c79c252ef116b4802cd04290694"],
        secondCloseFrames: ["a03df1075cc94e9b1671a379da86ca42", "097b62eaf55d7a919531410f38096f30"])

    private let sharedKeyExchange = Expected(
        firstKey: "d712ea9b1cdf9dabcc13a8212e06e0d4052b2eab33ec35519c9df8d8f9f8211d",
        firstNonce: "c270d31f62af7357b733c4a0",
        secondKey: "9fd7cffd3535a7184f8097a13bc97ddba0af36d76e26da06c1fbb029e87b6d21",
        secondNonce: "2280239a6eeda4ccf2698bb8",
        binding: "8b4cead12fd8b8984f6e392f356a44bdb47dd3540fb90dae25f06d19f0269d96",
        firstFrames: [
            "0453db23532b131d1e3a8b7998f2125f",
            "1212a8c4793c5b6c44775b8504baddf7d9193a05",
            "60968acd38b23192a1aa903198043038",
            "91ad8bb7980fdd5a35e30ec9add9eb74bd86993a",
        ],
        secondFrames: [
            "46be8779cb7f53762fd3ae438b339876",
            "ce4e2fd50a24781dc718640dd55ff6cc28f0b068",
            "cd4adddb33911457a0e35ef37f7ac7f3",
            "982d5785870641ab34b5766de928ba0484f0e362",
        ],
        firstCloseKey: "2cf74ae6437155e54cc137c3d04080fb8cf83c53ec2d4fd60a783fca41fe0ae5",
        secondCloseKey: "f61038bdc50d5a621c6828cc490db2adca3145fd052919ead9cb6154f053e7b8",
        firstCloseFrames: ["80d898365d74d8db80f5fbc8ef651c24", "d3cc82907ffae3cd4336966440695feb"],
        secondCloseFrames: ["f99da92a92f7df75865e960ba2e5d049", "0a5853887c50580afe05dd667d8dadd4"])

    @Test("X25519")
    func x25519() throws {
        let alice = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: alicePrivateKey)
        let bob = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bobPrivateKey)
        #expect(alice.publicKey.rawRepresentation == alicePublicKey)
        #expect(bob.publicKey.rawRepresentation == bobPublicKey)
        let secret = try alice.sharedSecretFromKeyAgreement(with: bob.publicKey).withUnsafeBytes { Data($0) }
        #expect(secret == x25519Secret)
    }

    @Test("Frame encodings and salt")
    func salt() {
        let alice = CanonicalEncoding.encode(.list([.data(alicePublicKey)]))
        let bob = CanonicalEncoding.encode(.list([.data(bobPublicKey)]))
        #expect(alice == hex("0600000000000000010400000000000000208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
        #expect(bob == hex("060000000000000001040000000000000020de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"))
        // Alice is the first side
        #expect(alice.lexicographicallyPrecedes(bob))

        let input = CanonicalEncoding.encode(.list([.string("SOIL-encryption"), .data(alice), .data(bob)]))
        #expect(input == hex("""
            06000000000000000303000000000000000f534f494c2d656e6372797074696f6e04000000000000003206000000000000\
            00010400000000000000208520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a040000000000\
            000032060000000000000001040000000000000020de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e14\
            6f882b4f
            """))
        #expect(Data(SHA256.hash(data: input)) == hex("46d2d87e92bfa3b494ac18c6159e9e90e07a1b92b60f40597e6e8243fef4ee52"))
    }

    @Test("Nonces")
    func nonces() {
        let initial = hex("ea0cb129ae8d7add6c587b02")
        #expect(SessionCipher.nonce(initial, counter: 0) == hex("ea0cb129ae8d7add6c587b02"))
        #expect(SessionCipher.nonce(initial, counter: 1) == hex("ea0cb129ae8d7add6c587b03"))
        #expect(SessionCipher.nonce(initial, counter: 1 << 32) == hex("ea0cb129ae8d7adc6c587b02"))
    }

    @Test("Key exchange")
    func keyExchangeVectors() throws {
        try check(secret: x25519Secret, expected: keyExchange)
    }

    @Test("Shared key")
    func sharedKeyVectors() throws {
        try check(secret: x25519Secret + sharedKey, expected: sharedKeyExchange)
    }

    /**
     Check the key derivation and the frames of both ciphers for a secret,
     both with an independent computation, and with the session ciphers of both sides.
     */
    private func check(secret: Data, expected: Expected) throws {
        let salt = hex("46d2d87e92bfa3b494ac18c6159e9e90e07a1b92b60f40597e6e8243fef4ee52")
        func derive(_ name: String, _ count: Int) -> Data {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: secret), salt: salt, info: Data("SOIL-encryption \(name)".utf8), outputByteCount: count)
                .withUnsafeBytes { Data($0) }
        }
        let first = derive("first", 44)
        let second = derive("second", 44)
        #expect(first.prefix(32) == hex(expected.firstKey))
        #expect(first.suffix(12) == hex(expected.firstNonce))
        #expect(second.prefix(32) == hex(expected.secondKey))
        #expect(second.suffix(12) == hex(expected.secondNonce))
        #expect(derive("binding", 32) == hex(expected.binding))
        #expect(derive("first close", 32) == hex(expected.firstCloseKey))
        #expect(derive("second close", 32) == hex(expected.secondCloseKey))

        let ciphers: [any FrameCipher] = [ChaChaPolyCipher(), AESGCMCipher()]
        for (index, cipher) in ciphers.enumerated() {
            let firstFrames = expected.firstFrames[(index * 2)...].prefix(2).map(hex)
            let secondFrames = expected.secondFrames[(index * 2)...].prefix(2).map(hex)
            let firstClose = hex(expected.firstCloseFrames[index])
            let secondClose = hex(expected.secondCloseFrames[index])

            // Independent encryption
            for (counter, plaintext) in [Data(), payload].enumerated() {
                let key = SymmetricKey(data: first.prefix(32))
                #expect(try cipher.seal(plaintext, key: key, nonce: SessionCipher.nonce(first.suffix(12), counter: UInt64(counter))) == firstFrames[counter])
                let otherKey = SymmetricKey(data: second.prefix(32))
                #expect(try cipher.seal(plaintext, key: otherKey, nonce: SessionCipher.nonce(second.suffix(12), counter: UInt64(counter))) == secondFrames[counter])
            }
            // The close frames use the close keys and counter 2
            let firstCloseKey = SymmetricKey(data: hex(expected.firstCloseKey))
            #expect(try cipher.seal(Data(), key: firstCloseKey, nonce: SessionCipher.nonce(first.suffix(12), counter: 2)) == firstClose)
            let secondCloseKey = SymmetricKey(data: hex(expected.secondCloseKey))
            #expect(try cipher.seal(Data(), key: secondCloseKey, nonce: SessionCipher.nonce(second.suffix(12), counter: 2)) == secondClose)

            // The session ciphers of both sides decrypt the frames of the other side
            let alice = try SessionCipher(secret: SymmetricKey(data: secret), sent: [alicePublicKey], received: [bobPublicKey], cipher: cipher)
            let bob = try SessionCipher(secret: SymmetricKey(data: secret), sent: [bobPublicKey], received: [alicePublicKey], cipher: cipher)
            #expect(alice.channelBinding == hex(expected.binding))
            #expect(bob.channelBinding == hex(expected.binding))
            #expect(bob.open(firstFrames[0]) == .frame(Data()))
            #expect(bob.open(firstFrames[1]) == .frame(payload))
            #expect(bob.open(firstClose) == .close)
            #expect(alice.open(secondFrames[0]) == .frame(Data()))
            #expect(alice.open(secondFrames[1]) == .frame(payload))
            #expect(alice.open(secondClose) == .close)

            // The session ciphers send the same frames
            let sent = SentFrames()
            _ = alice.send(Data(), through: sent)
            _ = alice.send(payload, through: sent)
            _ = alice.sendClose(through: sent)
            _ = bob.send(Data(), through: sent)
            _ = bob.send(payload, through: sent)
            _ = bob.sendClose(through: sent)
            #expect(sent.frames == firstFrames + [firstClose] + secondFrames + [secondClose])
        }
    }
}

/// Records sent frames, without a remote side
private final class SentFrames: FrameConnection, @unchecked Sendable {

    private let lock = NSLock()

    private var sent: [Data] = []

    var frames: [Data] {
        lock.withLock { sent }
    }

    func send(message: Data) -> any Request {
        lock.withLock { sent.append(message) }
        return CompletedRequest()
    }

    func setReceiver(_ receiver: (any FrameReceiver)?) -> any Request { CompletedRequest() }

    func getReceiver() async -> (any FrameReceiver)? { nil }

    func isOpen() async -> Bool { true }

    func close() -> any Request { CompletedRequest() }

    func onClose(perform block: @escaping @Sendable () -> Void) async { }
}

private func hex(_ string: String) -> Data {
    let digits = Array(string.utf8)
    return Data(stride(from: 0, to: digits.count, by: 2).map { UInt8(String(decoding: digits[$0...$0 + 1], as: UTF8.self), radix: 16)! })
}
