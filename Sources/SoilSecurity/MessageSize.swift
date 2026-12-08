import Foundation
import Soil

/**
 Estimates the memory occupied by decoded messages, to limit the messages held for a receiver.

 The estimate is the size of all strings and binary data, plus a fixed overhead for each message, node, sample and value.
 It's independent of the message encoding, and doesn't need to be exact, only proportional to the actual memory.
 */
package enum MessageSize {

    /// The estimated overhead of a message, e.g. its type, count and dates
    private static let messageOverhead = 64

    /// The estimated overhead of a node, path component or map entry
    private static let nodeOverhead = 32

    /// The estimated overhead of a sample, e.g. its timestamp
    private static let sampleOverhead = 16

    /// The estimated overhead of a value, e.g. a number
    private static let valueOverhead = 16

    /// Estimate the memory occupied by a message, in bytes
    package static func estimate(_ message: Message) -> Int {
        messageOverhead + estimate(message.path) + estimate(message.data)
    }

    private static func estimate(_ tree: SampleTree) -> Int {
        let samples = tree.samples.reduce(0) { $0 + sampleOverhead + estimate($1.value) }
        let children = tree.children.reduce(0) { $0 + nodeOverhead + $1.key.utf8.count + estimate($1.value) }
        return nodeOverhead + samples + children
    }

    private static func estimate(_ path: Path) -> Int {
        path.reduce(0) { $0 + nodeOverhead + $1.utf8.count }
    }

    private static func estimate(_ value: Value) -> Int {
        switch value {
        case .null, .integer, .double:
            valueOverhead
        case .string(let string):
            valueOverhead + string.utf8.count
        case .data(let data):
            valueOverhead + data.count
        case .path(let path):
            valueOverhead + estimate(path)
        case .list(let values):
            values.reduce(valueOverhead) { $0 + estimate($1) }
        case .map(let values):
            values.reduce(valueOverhead) { $0 + nodeOverhead + $1.key.utf8.count + estimate($1.value) }
        }
    }
}
