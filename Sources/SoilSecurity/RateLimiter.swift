import Foundation

/**
 A token bucket, which limits the rate of operations while allowing short bursts.

 The bucket holds up to `capacity` tokens, and refills one token per `refillInterval`.
 Each operation consumes tokens, and is only allowed if enough tokens are available.
 */
public struct TokenBucket<Instant: InstantProtocol>: Sendable where Instant.Duration == Duration {

    /// The maximum number of tokens
    public let capacity: Double

    /// The duration to refill one token
    public let refillInterval: Duration

    /// The available tokens at the time of the last update
    private var tokens: Double

    /// The time of the last update
    private var lastUpdate: Instant

    /**
     Create a full bucket.
     - Parameter capacity: The maximum number of tokens, i.e. the maximum burst of operations
     - Parameter refillInterval: The duration to refill one token
     - Parameter now: The current time
     */
    public init(capacity: Int, refillInterval: Duration, now: Instant) {
        precondition(capacity > 0, "The capacity must be positive")
        precondition(refillInterval > .zero, "The refill interval must be positive")
        self.capacity = Double(capacity)
        self.refillInterval = refillInterval
        self.tokens = Double(capacity)
        self.lastUpdate = now
    }

    /// The available tokens at a time
    public func tokens(at now: Instant) -> Double {
        let elapsed = lastUpdate.duration(to: now)
        guard elapsed > .zero else {
            return tokens
        }
        return min(capacity, tokens + elapsed / refillInterval)
    }

    /// Indicate if the bucket is full, so that it behaves like a new bucket
    public func isFull(at now: Instant) -> Bool {
        tokens(at: now) >= capacity
    }

    /**
     Consume tokens, if enough are available.
     - Parameter cost: The number of tokens to consume
     - Parameter now: The current time
     - Returns: `true`, if the tokens were consumed and the operation is allowed
     */
    public mutating func consume(_ cost: Double = 1, at now: Instant) -> Bool {
        update(to: now)
        guard tokens >= cost else {
            return false
        }
        tokens -= cost
        return true
    }

    /**
     Return consumed tokens, e.g. if an operation turned out to be legitimate.
     - Parameter amount: The number of tokens to return, the bucket never exceeds its capacity
     - Parameter now: The current time
     */
    public mutating func refund(_ amount: Double = 1, at now: Instant) {
        update(to: now)
        tokens = min(capacity, tokens + amount)
    }

    private mutating func update(to now: Instant) {
        tokens = tokens(at: now)
        if lastUpdate < now {
            lastUpdate = now
        }
    }
}

/**
 Limits the rate of operations separately for different keys, e.g. authentication attempts for each remote address.

 Each key has a ``TokenBucket``, which is created on the first operation.
 To limit the memory, at most `maxKeys` buckets are kept:
 Full buckets are removed first, then the buckets with the most tokens, which had the least recent activity.
 */
public final class RateLimiter<Key: Hashable & Sendable, C: Clock>: @unchecked Sendable where C.Duration == Duration {

    private let lock = NSLock()

    private let clock: C

    private let capacity: Int

    private let refillInterval: Duration

    private let maxKeys: Int

    private var buckets: [Key: TokenBucket<C.Instant>] = [:]

    /**
     Create a rate limiter.
     - Parameter capacity: The maximum burst of operations for each key
     - Parameter refillInterval: The duration after which one more operation is allowed
     - Parameter maxKeys: The maximum number of keys to track
     - Parameter clock: The clock to measure time, e.g. a manual clock for tests
     */
    public init(capacity: Int, refillInterval: Duration, maxKeys: Int = 10_000, clock: C) {
        precondition(maxKeys > 0, "The maximum number of keys must be positive")
        self.clock = clock
        self.capacity = capacity
        self.refillInterval = refillInterval
        self.maxKeys = maxKeys
        // Check the parameters early
        _ = TokenBucket(capacity: capacity, refillInterval: refillInterval, now: clock.now)
    }

    /**
     Consume tokens for a key, if enough are available.
     - Parameter key: The key, e.g. the remote address of a client
     - Parameter cost: The number of tokens to consume
     - Returns: `true`, if the operation is allowed
     */
    public func consume(_ key: Key, cost: Double = 1) -> Bool {
        let now = clock.now
        return lock.withLock {
            var bucket = buckets[key] ?? TokenBucket(capacity: capacity, refillInterval: refillInterval, now: now)
            let isAllowed = bucket.consume(cost, at: now)
            buckets[key] = bucket
            if buckets.count > maxKeys {
                removeBuckets(at: now)
            }
            return isAllowed
        }
    }

    /**
     Return consumed tokens for a key.
     - Parameter key: The key
     - Parameter amount: The number of tokens to return
     */
    public func refund(_ key: Key, amount: Double = 1) {
        let now = clock.now
        lock.withLock {
            guard var bucket = buckets[key] else {
                return
            }
            bucket.refund(amount, at: now)
            buckets[key] = bucket.isFull(at: now) ? nil : bucket
        }
    }

    /// The available tokens for a key
    public func tokens(for key: Key) -> Double {
        let now = clock.now
        return lock.withLock {
            buckets[key]?.tokens(at: now) ?? Double(capacity)
        }
    }

    /// Remove full buckets, and the buckets with the most tokens if there are still too many
    private func removeBuckets(at now: Instant) {
        buckets = buckets.filter { !$0.value.isFull(at: now) }
        let excess = buckets.count - maxKeys * 9 / 10
        guard excess > 0 else {
            return
        }
        let removed = buckets
            .map { (key: $0.key, tokens: $0.value.tokens(at: now)) }
            .sorted { $0.tokens > $1.tokens }
            .prefix(excess)
        removed.forEach { buckets[$0.key] = nil }
    }

    private typealias Instant = C.Instant
}

extension RateLimiter where C == ContinuousClock {

    /**
     Create a rate limiter which uses the continuous clock.
     - Parameter capacity: The maximum burst of operations for each key
     - Parameter refillInterval: The duration after which one more operation is allowed
     - Parameter maxKeys: The maximum number of keys to track
     */
    public convenience init(capacity: Int, refillInterval: Duration, maxKeys: Int = 10_000) {
        self.init(capacity: capacity, refillInterval: refillInterval, maxKeys: maxKeys, clock: ContinuousClock())
    }
}
