/**
 The reason why establishing an encrypted connection failed.
 */
public enum EncryptionError: String, Error, Sendable, CaseIterable {

    /// The remote side failed to prove its key, e.g. with an invalid signature
    case invalidCredentials

    /// The remote side derived different keys, e.g. because it uses a different shared key, method or cipher
    case keyMismatch

    /// The remote side sent a handshake frame which does not fit the method, e.g. if it uses a different method
    case invalidFrame

    /// The handshake did not complete in time
    case timedOut

    /// The connection was closed during the handshake
    case connectionClosed

    /// Indicate that the failure may be temporary, so that connecting again later may succeed
    public var isTemporary: Bool {
        switch self {
        case .timedOut, .connectionClosed, .invalidFrame: true
        case .invalidCredentials, .keyMismatch: false
        }
    }
}

extension EncryptionError: CustomStringConvertible {

    public var description: String {
        switch self {
        case .invalidCredentials: "The remote side failed to prove its key"
        case .keyMismatch: "The remote side derived different keys"
        case .invalidFrame: "The remote side sent a frame that does not fit the encryption handshake"
        case .timedOut: "The encryption handshake did not complete in time"
        case .connectionClosed: "The connection was closed during the encryption handshake"
        }
    }
}
