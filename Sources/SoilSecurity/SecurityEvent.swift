import Foundation
import Soil

/**
 An event which is relevant for the security of a system, e.g. for audit logs or monitoring.

 Events never contain secrets, such as tokens, keys or proofs.
 */
public enum SecurityEvent: Sendable {

    /// A client was authenticated
    case authenticated(identity: String)

    /// The authentication of a client failed
    case authenticationFailed(reason: any Error)

    /// The handshake of an encrypted connection failed
    case encryptionFailed(reason: any Error)

    /// A message was (partially) denied by an access policy
    case accessDenied(identity: String, operation: AccessOperation, path: Path)

    /// A limit was exceeded, e.g. the size or rate of messages
    case limitExceeded(identity: String?, limit: String)

    /// The remote side violated a protocol, e.g. by sending a modified encrypted frame
    case protocolViolation(reason: String)
}

/// Receives security events
public typealias SecurityEventHandler = @Sendable (SecurityEvent) -> Void

extension SecurityEvent: CustomStringConvertible {

    public var description: String {
        switch self {
        case .authenticated(let identity):
            "Authenticated '\(identity)'"
        case .authenticationFailed(let reason):
            "Authentication failed: \(reason)"
        case .encryptionFailed(let reason):
            "Encryption failed: \(reason)"
        case .accessDenied(let identity, let operation, let path):
            "Denied \(operation.rawValue) of \(path) for '\(identity)'"
        case .limitExceeded(let identity, let limit):
            "Limit exceeded" + (identity.map { " by '\($0)'" } ?? "") + ": \(limit)"
        case .protocolViolation(let reason):
            "Protocol violation: \(reason)"
        }
    }

    /// The log level of the event
    public var logLevel: LogLevel {
        switch self {
        case .authenticated: .info
        case .authenticationFailed, .encryptionFailed, .accessDenied, .limitExceeded: .warning
        case .protocolViolation: .error
        }
    }
}

extension Logger {

    /**
     Log a security event with its log level.

     Pass the function as the event handler of security components, e.g. `onEvent: logger.log(securityEvent:)`
     */
    public func log(securityEvent event: SecurityEvent) {
        log(event.logLevel, event.description)
    }
}
