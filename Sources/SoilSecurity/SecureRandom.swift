import Foundation

/**
 Random bytes from a cryptographically secure generator.
 */
public enum SecureRandom {

    /**
     Create random bytes, e.g. for nonces or keys.
     - Parameter count: The number of bytes
     - Returns: The random bytes
     */
    public static func bytes(_ count: Int) -> Data {
        var generator = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: .min ... .max, using: &generator) })
    }
}
