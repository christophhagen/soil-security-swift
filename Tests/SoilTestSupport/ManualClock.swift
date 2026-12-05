import Foundation

/// A clock which only advances when requested, for tests of time-dependent behaviour
public final class ManualClock: Clock, @unchecked Sendable {

    public struct Instant: InstantProtocol {

        let offset: Duration

        public func advanced(by duration: Duration) -> Instant {
            Instant(offset: offset + duration)
        }

        public func duration(to other: Instant) -> Duration {
            other.offset - offset
        }

        public static func < (lhs: Instant, rhs: Instant) -> Bool {
            lhs.offset < rhs.offset
        }
    }

    private let lock = NSLock()

    private var current = Instant(offset: .zero)

    public init() { }

    public var now: Instant {
        lock.withLock { current }
    }

    public var minimumResolution: Duration {
        .zero
    }

    public func sleep(until deadline: Instant, tolerance: Duration?) async throws { }

    /// Advance the time
    public func advance(by duration: Duration) {
        lock.withLock { current = current.advanced(by: duration) }
    }
}
