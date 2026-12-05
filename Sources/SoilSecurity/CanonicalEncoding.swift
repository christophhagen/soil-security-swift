import Foundation
import Soil

/**
 An unambiguous byte representation of SOIL values, independent of the message encoding.

 The representation is used as input for hashes and signatures, so that both sides of a connection compute the same bytes.
 Each value starts with a type tag, followed by its content:
 Numbers are 8 bytes big-endian (doubles as their bit pattern),
 strings, data, paths, lists and maps are prefixed with their length (8 bytes big-endian),
 and the entries of maps are sorted by the UTF-8 bytes of their keys.
 */
package enum CanonicalEncoding {

    /// Append a value to the data
    package static func append(_ value: Value, to data: inout Data) {
        switch value {
        case .null:
            data.append(0)
        case .integer(let integer):
            data.append(1)
            append(UInt64(bitPattern: Int64(integer)), to: &data)
        case .double(let double):
            data.append(2)
            append(double.bitPattern, to: &data)
        case .string(let string):
            data.append(3)
            append(string, to: &data)
        case .data(let bytes):
            data.append(4)
            append(bytes, to: &data)
        case .path(let path):
            data.append(5)
            append(UInt64(path.count), to: &data)
            path.forEach { append($0, to: &data) }
        case .list(let values):
            data.append(6)
            append(UInt64(values.count), to: &data)
            values.forEach { append($0, to: &data) }
        case .map(let values):
            data.append(7)
            append(values, to: &data)
        }
    }

    /// Append named values, sorted by the UTF-8 bytes of the names
    package static func append(_ fields: [String: Value], to data: inout Data) {
        append(UInt64(fields.count), to: &data)
        for (key, value) in fields.sorted(by: { $0.key.utf8.lexicographicallyPrecedes($1.key.utf8) }) {
            append(key, to: &data)
            append(value, to: &data)
        }
    }

    /// Append a string with its length
    package static func append(_ string: String, to data: inout Data) {
        append(Data(string.utf8), to: &data)
    }

    /// Append bytes with their length
    package static func append(_ bytes: Data, to data: inout Data) {
        append(UInt64(bytes.count), to: &data)
        data.append(bytes)
    }

    /// Append an integer as 8 bytes big-endian
    package static func append(_ integer: UInt64, to data: inout Data) {
        withUnsafeBytes(of: integer.bigEndian) { data.append(contentsOf: $0) }
    }
}
