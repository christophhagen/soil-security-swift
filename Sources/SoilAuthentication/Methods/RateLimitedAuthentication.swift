import SoilSecurity

/**
 Limits the rate of authentication attempts of another method, e.g. for each remote address.

 Each attempt consumes a token of the limiter, which is returned if the remote side is authenticated.
 So only failed (and concurrent) attempts are limited, and authenticated components can always connect again.
 If no token is available, the handshake fails immediately with ``AuthenticationError/rateLimited``,
 which is reported to the remote side as a rejection, and as `SecurityEvent.limitExceeded`.

 ```swift
 // Shared by all connections: Bursts of 5 failed attempts, then one attempt per minute for each address
 let limiter = RateLimiter<String, ContinuousClock>(capacity: 5, refillInterval: .seconds(60))

 // For each connection
 let method = verification.rateLimited(by: limiter, key: remoteAddress)
 ```
 */
public struct RateLimitedAuthentication<Method: AuthenticationMethod, Key: Hashable & Sendable, C: Clock>: AuthenticationMethod where C.Duration == Duration {

    /// The method performing the authentication
    public let method: Method

    private let limiter: RateLimiter<Key, C>

    private let key: Key

    /**
     Limit the authentication attempts of a method.
     - Parameter method: The method performing the authentication
     - Parameter limiter: The limiter, shared by all connections
     - Parameter key: The key of the attempt, e.g. the remote address of the connection
     */
    public init(_ method: Method, limiter: RateLimiter<Key, C>, key: Key) {
        self.method = method
        self.limiter = limiter
        self.key = key
    }

    public func authenticate(_ handshake: AuthenticationHandshake) async throws -> Identity? {
        guard limiter.consume(key) else {
            throw AuthenticationError.rateLimited
        }
        let identity = try await method.authenticate(handshake)
        limiter.refund(key)
        return identity
    }
}

extension AuthenticationMethod {

    /**
     Limit the rate of authentication attempts with this method.
     - Parameter limiter: The limiter, shared by all connections
     - Parameter key: The key of the attempt, e.g. the remote address of the connection
     */
    public func rateLimited<Key, C>(by limiter: RateLimiter<Key, C>, key: Key) -> RateLimitedAuthentication<Self, Key, C> {
        RateLimitedAuthentication(self, limiter: limiter, key: key)
    }
}
