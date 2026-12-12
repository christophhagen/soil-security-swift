import Crypto
import Foundation
import Soil
@testable import SoilSecurity
import SoilTestSupport
import Testing

// MARK: Canonical encoding

@Test func canonicalEncodingIsIndependentOfOrder() {
    var first = Data()
    var second = Data()
    CanonicalEncoding.append(["b": .integer(2), "a": .string("x")], to: &first)
    CanonicalEncoding.append(["a": .string("x"), "b": .integer(2)], to: &second)
    #expect(first == second)
}

@Test func canonicalEncodingDistinguishesValues() {
    let values: [Value] = [
        .null, .integer(1), .double(1), .string("1"), .data(Data("1".utf8)), .path(["1"]),
        .list([.integer(1)]), .map(["1": .integer(1)]),
        // Length prefixes prevent ambiguities between adjacent values
        .list([.string("ab"), .string("c")]), .list([.string("a"), .string("bc")]),
    ]
    let encoded = values.map { value in
        var data = Data()
        CanonicalEncoding.append(value, to: &data)
        return data
    }
    #expect(Set(encoded).count == values.count)
}

// MARK: Keys

@Test func signingKeysVerifyTheirSignatures() throws {
    let data = Data("content".utf8)
    let ed25519 = Curve25519.Signing.PrivateKey()
    let p256 = P256.Signing.PrivateKey()
    let hmac = HMACKey(data: SecureRandom.bytes(32))
    let pairs: [(any SigningKey, any VerificationKey)] = [
        (ed25519, ed25519.publicKey), (p256, p256.publicKey), (hmac, hmac),
    ]
    for (signer, verifier) in pairs {
        let signature = try signer.sign(data)
        #expect(verifier.verify(signature, for: data))
        // Evaluated outside #expect: the macro's call decomposition on an existential
        // receiver trips a type-checker assertion in the Swift 6.2 Windows toolchain.
        let verifiesOtherData = verifier.verify(signature, for: Data("other".utf8))
        #expect(!verifiesOtherData)
    }
    let otherKeyVerifies = Curve25519.Signing.PrivateKey().publicKey.verify(try ed25519.sign(data), for: data)
    #expect(!otherKeyVerifies)
}

@Test func secureRandomBytesDiffer() {
    #expect(SecureRandom.bytes(32).count == 32)
    #expect(SecureRandom.bytes(32) != SecureRandom.bytes(32))
}

// MARK: Rate limiting

@Test func tokenBucketRefills() {
    let clock = ManualClock()
    var bucket = TokenBucket(capacity: 2, refillInterval: .seconds(10), now: clock.now)
    var results: [Bool] = []
    results.append(bucket.consume(at: clock.now))
    results.append(bucket.consume(at: clock.now))
    results.append(bucket.consume(at: clock.now))
    clock.advance(by: .seconds(5))
    results.append(bucket.consume(at: clock.now))
    clock.advance(by: .seconds(5))
    results.append(bucket.consume(at: clock.now))
    #expect(results == [true, true, false, false, true])
    // Never exceeds the capacity
    clock.advance(by: .seconds(1000))
    #expect(bucket.tokens(at: clock.now) == 2)
}

@Test func rateLimiterSeparatesKeys() {
    let clock = ManualClock()
    let limiter = RateLimiter<String, ManualClock>(capacity: 1, refillInterval: .seconds(60), clock: clock)
    #expect(limiter.consume("a"))
    #expect(!limiter.consume("a"))
    #expect(limiter.consume("b"))
    limiter.refund("a")
    #expect(limiter.consume("a"))
    clock.advance(by: .seconds(60))
    #expect(limiter.consume("a"))
}

@Test func rateLimiterKeepsThrottledKeysWhenFull() {
    let clock = ManualClock()
    let limiter = RateLimiter<Int, ManualClock>(capacity: 2, refillInterval: .seconds(60), maxKeys: 10, clock: clock)
    // Key 0 is throttled
    #expect(limiter.consume(0))
    #expect(limiter.consume(0))
    #expect(!limiter.consume(0))
    // Many other keys with fewer attempts
    for key in 1...100 {
        _ = limiter.consume(key)
    }
    #expect(!limiter.consume(0))
}

// MARK: Events

@Test func eventsDescribeWithoutSecrets() {
    let event = SecurityEvent.accessDenied(identity: "sensor", operation: .write, path: ["a"])
    #expect(event.description.contains("sensor"))
    #expect(event.logLevel == .warning)
}

@Test func customEventsHaveTheirOwnLevel() {
    let event = SecurityEvent.custom(name: "tokenExpired", identity: "sensor", details: "Expired 5 minutes ago", logLevel: .info)
    #expect(event.description == "tokenExpired by 'sensor': Expired 5 minutes ago")
    #expect(event.logLevel == .info)
    #expect(SecurityEvent.custom(name: "quota", identity: nil, details: "10 messages").logLevel == .warning)
}

@Test func canonicalEncodingOfSingleValues() {
    var data = Data()
    CanonicalEncoding.append(.list(["a", .integer(1)]), to: &data)
    #expect(CanonicalEncoding.encode(.list(["a", .integer(1)])) == data)
}

// MARK: Held elements

@Test func messageSizeGrowsWithContent() {
    let small = MessageSize.estimate(.value(.data(Data(count: 10)), for: ["a"]))
    let large = MessageSize.estimate(.value(.data(Data(count: 10_000)), for: ["a"]))
    #expect(large - small == 9_990)
    let nested = MessageSize.estimate(.value(.list([.string("abc"), .map(["key": .integer(1)])]), for: ["a", "b"]))
    #expect(nested > small)
}

@Test func heldRelayLimitsTheSizeBeforeRelease() async {
    let relay = HeldRelay<Data>(limit: 10, size: \.count)
    #expect(relay.push(Data(count: 6)) != nil)
    #expect(relay.push(Data(count: 4)) != nil)
    // Exceeds the limit
    #expect(relay.push(Data(count: 1)) == nil)

    let received = Locked<[Int]>([])
    await relay.release { frame in
        received.value.append(frame.count)
        return CompletedRequest()
    }.wait()
    // Not limited after the release
    #expect(relay.push(Data(count: 100)) != nil)
    #expect(received.value == [6, 4, 100])
}

/// A value protected by a lock
private final class Locked<Value: Sendable>: @unchecked Sendable {

    private let lock = NSLock()

    private var stored: Value

    init(_ value: Value) {
        self.stored = value
    }

    var value: Value {
        get { lock.withLock { stored } }
        set { lock.withLock { stored = newValue } }
    }
}
