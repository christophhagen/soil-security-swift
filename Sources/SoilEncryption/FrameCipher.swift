import Crypto
import Foundation

/**
 An authenticated cipher (AEAD), which encrypts the frames of a connection.

 The cipher is independent of the ``EncryptionMethod``, so that any method can be combined with any cipher.
 Both sides of a connection must use the same cipher, since ciphers are not negotiated.
 Keys are always 32 bytes, and nonces 12 bytes, which are unique for each frame.
 A custom cipher may also only authenticate the frames without encrypting them (e.g. with HMAC-SHA256 over the nonce and the frame),
 see "Integrity without confidentiality" in the encryption guide (docs/Encryption.md).
 Keys are not renewed during a connection, so the connection is closed once a key has encrypted ``byteLimit`` bytes,
 and a new connection must be established.
 */
public protocol FrameCipher: Sendable {

    /// The maximum number of bytes encrypted with one key, so that the security bounds of the cipher hold
    var byteLimit: UInt64 { get }

    /**
     Encrypt and authenticate a frame.
     - Parameter frame: The frame to encrypt
     - Parameter key: The key of the direction (32 bytes)
     - Parameter nonce: The nonce of the frame (12 bytes), which is never reused with the same key
     - Returns: The ciphertext, followed by the authentication tag
     */
    func seal(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data

    /**
     Check and decrypt a frame.
     - Parameter frame: The ciphertext, followed by the authentication tag
     - Parameter key: The key of the direction (32 bytes)
     - Parameter nonce: The expected nonce of the frame (12 bytes)
     - Returns: The decrypted frame
     - Throws: An error, if the frame was modified, or was encrypted with a different key or nonce
     */
    func open(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data
}

extension FrameCipher {

    /// No limit, other than the number of frames (2^64)
    public var byteLimit: UInt64 { .max }
}

/**
 Encrypts frames with ChaCha20-Poly1305 (RFC 8439), with a tag of 16 bytes.

 The default cipher, which is fast on all platforms, also without hardware acceleration.
 The amount of data per key is not limited in practice, since each frame has a unique nonce.
 */
public struct ChaChaPolyCipher: FrameCipher {

    public init() { }

    public func seal(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        let box = try ChaChaPoly.seal(frame, using: key, nonce: ChaChaPoly.Nonce(data: nonce))
        return box.ciphertext + box.tag
    }

    public func open(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        let box = try ChaChaPoly.SealedBox(combined: try ChaChaPoly.Nonce(data: nonce) + frame)
        return try ChaChaPoly.open(box, using: key)
    }
}

/**
 Encrypts frames with AES-256-GCM, with a tag of 16 bytes.

 Use it where AES is required, or accelerated by hardware.
 Each key encrypts at most 2^38 bytes (256 GiB), similar to the limit of TLS 1.3 (RFC 8446, section 5.5),
 after which the connection is closed.
 */
public struct AESGCMCipher: FrameCipher {

    public init() { }

    public var byteLimit: UInt64 { 1 << 38 }

    public func seal(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        let box = try AES.GCM.seal(frame, using: key, nonce: AES.GCM.Nonce(data: nonce))
        return box.ciphertext + box.tag
    }

    public func open(_ frame: Data, key: SymmetricKey, nonce: Data) throws -> Data {
        let box = try AES.GCM.SealedBox(combined: try AES.GCM.Nonce(data: nonce) + frame)
        return try AES.GCM.open(box, using: key)
    }
}

extension FrameCipher where Self == ChaChaPolyCipher {

    /// ChaCha20-Poly1305
    public static var chaChaPoly: ChaChaPolyCipher {
        ChaChaPolyCipher()
    }
}

extension FrameCipher where Self == AESGCMCipher {

    /// AES-256-GCM
    public static var aesGCM: AESGCMCipher {
        AESGCMCipher()
    }
}
