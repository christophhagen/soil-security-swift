import Foundation
import Soil

/**
 A message exchanged during an authentication handshake.

 Each handshake message is transmitted as a data message with an empty path and a set of named fields:
 The data tree has no samples at the root, and each field is a child node with exactly one sample without a timestamp.
 The `type` field (a string) identifies the step of the handshake.

 Received messages are checked strictly, and any deviation from the form is treated as ``AuthenticationError/invalidMessage``.
 The `time`, `id` and `count` properties of the message are ignored, as for other data messages.
 */
public struct HandshakeMessage: Sendable {

    /// The maximum number of fields in a received message, including the `type`
    public static let maxFieldCount = 16

    /// The name of the field containing the type
    static let typeField = "type"

    /// The step of the handshake, e.g. `hello`
    public let type: String

    /// The fields of the message, excluding the type
    public let fields: [String: Value]

    /**
     Create a message.
     - Parameter type: The step of the handshake, e.g. `hello`
     - Parameter fields: The fields of the message. A `type` field is replaced by the `type`.
     */
    public init(_ type: String, _ fields: [String: Value] = [:]) {
        self.type = type
        self.fields = fields.filter { $0.key != Self.typeField }
    }

    /// Get a field
    public subscript(name: String) -> Value? {
        fields[name]
    }

    /**
     Get a string field.
     - Throws: ``AuthenticationError/invalidMessage`` if the field is missing or not a string
     */
    public func string(_ name: String) throws(AuthenticationError) -> String {
        guard case .string(let string) = fields[name] else {
            throw .invalidMessage
        }
        return string
    }

    /**
     Get a data field.
     - Parameter name: The name of the field
     - Parameter count: The required number of bytes, if any
     - Throws: ``AuthenticationError/invalidMessage`` if the field is missing, not data, or has the wrong length
     */
    public func data(_ name: String, count: Int? = nil) throws(AuthenticationError) -> Data {
        guard case .data(let data) = fields[name], count == nil || data.count == count else {
            throw .invalidMessage
        }
        return data
    }
}

extension HandshakeMessage {

    /// The final message of the server, if the client is authenticated
    static let accepted = "accepted"

    /// The final message of the server, if the credentials are invalid
    static let rejected = "rejected"

    /// The SOIL message transmitting the handshake message
    var message: Message {
        var children = fields.mapValues { SampleTree(value: $0) }
        children[Self.typeField] = SampleTree(value: .string(type))
        return .tree(SampleTree(children: children), for: [])
    }

    /**
     Decode a received message.
     - Throws: ``AuthenticationError/invalidMessage`` if the message is not a valid handshake message
     */
    init(decoding message: Message) throws(AuthenticationError) {
        let tree = message.data
        guard message.type == .data, message.path.isEmpty, tree.samples.isEmpty, tree.children.count <= Self.maxFieldCount else {
            throw .invalidMessage
        }
        var fields: [String: Value] = [:]
        for (name, node) in tree.children {
            guard node.children.isEmpty, node.samples.count == 1 else {
                throw .invalidMessage
            }
            fields[name] = node.samples[0].value
        }
        guard case .string(let type) = fields[Self.typeField] else {
            throw .invalidMessage
        }
        self.init(type, fields)
    }
}

extension HandshakeMessage: CustomStringConvertible {

    /// The type and field names, without values, which may contain secrets
    public var description: String {
        "\(type) (\(fields.keys.sorted().joined(separator: ", ")))"
    }
}
