import Crypto
import Foundation
import Soil
import SoilSecurity

/// The label of the key derivation
private let label = "SOIL-encryption"

/// The size of the keys of both directions
private let keySize = 32

/// The size of the nonces of the ciphers
private let nonceSize = 12

/**
 Encrypts and decrypts the frames of a connection, with the keys derived from a handshake.

 Each direction has its own key and initial nonce, and counts its frames.
 The nonce of a frame is the initial nonce, XORed with the counter (big-endian) in the last 8 bytes.
 Counters are not transmitted, since frame connections deliver frames reliably and in order,
 so that modified, dropped, replayed and reordered frames can't be decrypted.
 Once the sending key reaches the byte limit of the cipher, no further frames are encrypted.

 Each direction also has a close key, which only encrypts the empty close frame with the next counter.
 The close frame can't be forged or confused with a data frame, and it can only be decrypted
 if no frames before it were dropped, so that a truncated connection is detected.
 */
final class SessionCipher: @unchecked Sendable {

    /// A decrypted frame
    enum Opened: Equatable {

        /// A data frame with its payload
        case frame(Data)

        /// The close frame of the remote side
        case close
    }

    private struct Direction {

        let key: SymmetricKey

        let nonce: Data

        /// The key of the close frame
        let closeKey: SymmetricKey

        /// The number of frames processed so far
        var counter: UInt64 = 0

        /// The number of bytes processed so far
        var byteCount: UInt64 = 0

        init(_ material: SymmetricKey, closeKey: SymmetricKey) {
            let bytes = material.withUnsafeBytes { Data($0) }
            self.key = SymmetricKey(data: bytes.prefix(keySize))
            self.nonce = bytes.suffix(nonceSize)
            self.closeKey = closeKey
        }

        /**
         Get the nonce for the next frame, and increment the counters.
         - Parameter size: The size of the frame
         - Parameter limit: The maximum number of bytes processed with the key
         - Returns: The nonce, or `nil` if the key reached its usage limit
         */
        mutating func nextNonce(size: Int, limit: UInt64) -> Data? {
            let (total, overflow) = byteCount.addingReportingOverflow(UInt64(size))
            guard counter < .max, !overflow, total <= limit else {
                return nil
            }
            byteCount = total
            let nonce = SessionCipher.nonce(self.nonce, counter: counter)
            counter += 1
            return nonce
        }

        /**
         Get the nonce for the close frame, and increment the counter.

         The close frame may use the last counter (2^64 − 1), which data frames can't use,
         so that a connection can always be closed. No frame follows the close frame.
         */
        mutating func closeNonce() -> Data {
            let nonce = SessionCipher.nonce(self.nonce, counter: counter)
            counter &+= 1
            return nonce
        }
    }

    /**
     Compute the nonce of a frame.
     - Parameter initial: The initial nonce of the direction (12 bytes)
     - Parameter counter: The counter of the frame
     - Returns: The initial nonce, where the last 8 bytes are XORed with the counter (big-endian)
     */
    static func nonce(_ initial: Data, counter: UInt64) -> Data {
        var nonce = initial
        withUnsafeBytes(of: counter.bigEndian) { counter in
            for (index, byte) in counter.enumerated() {
                nonce[nonce.startIndex + nonceSize - 8 + index] ^= byte
            }
        }
        return nonce
    }

    private let cipher: any FrameCipher

    private let lock = NSLock()

    private var sending: Direction

    private var receiving: Direction

    /// Indicate that a frame could not be decrypted, so that no further frames are decrypted
    private var isFailed = false

    /// Indicate that the close frame was sent, so that no further frames are encrypted
    private var isSendingClosed = false

    /// Indicate that the close frame was received, so that no further frames are decrypted
    private var isReceivingClosed = false

    /// A secret value which is unique to the session, and identical on both sides
    let channelBinding: Data

    /**
     Derive the keys of a session.

     The frames of both sides are ordered by their canonical encoding, so that both sides derive the same keys
     without fixed roles. The side whose frames come first uses the `first` key for sending.
     - Parameter secret: The secret returned by the method
     - Parameter sent: The handshake frames sent by this side
     - Parameter received: The handshake frames received from the remote side
     - Parameter cipher: The cipher for the frames
     - Throws: ``EncryptionError/invalidFrame``, if the remote side sent the same frames as this side, e.g. by reflecting them
     */
    init(secret: SymmetricKey, sent: [Data], received: [Data], cipher: any FrameCipher) throws(EncryptionError) {
        let local = Self.encode(sent)
        let remote = Self.encode(received)
        guard local != remote else {
            throw .invalidFrame
        }
        let isFirst = local.lexicographicallyPrecedes(remote)
        var transcript = Data()
        CanonicalEncoding.append(.list([.string(label), .data(isFirst ? local : remote), .data(isFirst ? remote : local)]), to: &transcript)
        let salt = Data(SHA256.hash(data: transcript))

        func derive(_ name: String, _ count: Int) -> SymmetricKey {
            HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, salt: salt, info: Data("\(label) \(name)".utf8), outputByteCount: count)
        }
        let first = Direction(derive("first", keySize + nonceSize), closeKey: derive("first close", keySize))
        let second = Direction(derive("second", keySize + nonceSize), closeKey: derive("second close", keySize))
        self.sending = isFirst ? first : second
        self.receiving = isFirst ? second : first
        self.channelBinding = derive("binding", 32).withUnsafeBytes { Data($0) }
        self.cipher = cipher
    }

    /// Encode the frames of one side, so that they can't be shifted between each other
    private static func encode(_ frames: [Data]) -> Data {
        var data = Data()
        CanonicalEncoding.append(.list(frames.map { .data($0) }), to: &data)
        return data
    }

    /**
     Encrypt a frame, and send it.

     The frame is sent while the counter is locked, so that frames are sent in the order of their counters.
     - Returns: The request of the connection, or `nil` if the frame could not be encrypted, e.g. if the key reached its usage limit,
       or the close frame was sent
     */
    func send(_ frame: Data, through connection: any FrameConnection) -> (any Request)? {
        lock.withLock {
            guard !isSendingClosed, let nonce = sending.nextNonce(size: frame.count, limit: cipher.byteLimit), let sealed = try? cipher.seal(frame, key: sending.key, nonce: nonce) else {
                return nil
            }
            return connection.send(message: sealed)
        }
    }

    /**
     Encrypt the close frame, and send it.

     The close frame is an empty frame, encrypted with the close key and the next counter.
     It's sent regardless of the usage limit of the key, and no frames are encrypted afterwards.
     - Returns: The request of the connection, or `nil` if the close frame was already sent
     */
    func sendClose(through connection: any FrameConnection) -> (any Request)? {
        lock.withLock {
            guard !isSendingClosed else {
                return nil
            }
            isSendingClosed = true
            guard let sealed = try? cipher.seal(Data(), key: sending.closeKey, nonce: sending.closeNonce()) else {
                return nil
            }
            return connection.send(message: sealed)
        }
    }

    /**
     Decrypt the next received frame.

     A frame which can't be decrypted with the key of the direction is tried with the close key,
     since the close frame is only distinguished by its key.
     - Returns: The decrypted frame, the close frame, or `nil` if the frame is invalid,
       or follows an invalid frame or the close frame
     */
    func open(_ frame: Data) -> Opened? {
        lock.withLock {
            guard !isFailed, !isReceivingClosed else {
                isFailed = true
                return nil
            }
            // The byte limit is enforced by the sender, since the size of the plaintext is only known after decryption.
            // Data frames can't use the last counter, which is reserved for the close frame.
            let counter = receiving.counter
            let nonce = Self.nonce(receiving.nonce, counter: counter)
            if counter < .max, let opened = try? cipher.open(frame, key: receiving.key, nonce: nonce) {
                receiving.counter += 1
                return .frame(opened)
            }
            if let opened = try? cipher.open(frame, key: receiving.closeKey, nonce: nonce), opened.isEmpty {
                isReceivingClosed = true
                return .close
            }
            isFailed = true
            return nil
        }
    }
}
