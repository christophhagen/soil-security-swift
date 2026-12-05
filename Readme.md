# SoilSecurity

Security features for [SOIL](https://github.com/DLR-RB/soil-core-swift) connections.

The package contains:

- `SoilAuthentication`: Authenticate connections with a handshake of SOIL messages, using tokens, shared keys or signatures.
- `SoilEncryption`: Encrypt and authenticate all frames of a connection with keys established by the handshake.
- `SoilAuthorization`: Restrict which paths a connected component may read, write and delete, with access policies.
- `SoilSecurity`: Shared primitives, such as signing keys, rate limiting and security events.

The modules only depend on SOIL and [Swift Crypto](https://github.com/apple/swift-crypto), and work with any transport and encoding.
The design and possible extensions are described in the [roadmap](docs/Roadmap.md).

## Installation

Add the package to the dependencies of your `Package.swift`, and add the product to your target:

```swift
.package(url: "https://github.com/christophhagen/soil-security-swift.git", branch: "main"),
...
.product(name: "SoilAuthentication", package: "soil-security-swift"),
.product(name: "SoilEncryption", package: "soil-security-swift"),
.product(name: "SoilAuthorization", package: "soil-security-swift"),
```

The package requires Swift 6.2 or later, and supports macOS 13, iOS 16, tvOS 16, watchOS 9, Linux and Windows.

## Authentication

TODO

## Encryption

TODO

## Authorization

The `SoilAuthorization` module restricts access to a storage with an `AccessPolicy`.
The policy is applied by wrapping the storage before hosting it over a connection, so that each connection uses its own policy:

```swift
import SoilAuthorization

let shared = SharedObservingStorage(wrapping: storage)

// Server: after authenticating a client
let client = await shared.makeClient()
let hosted = await messages.host(client, policy: { identity, scopes in
    var policy = AccessPolicy()                                     // Denies everything
    policy.allow(.read, at: ["sensors"])                            // The full sub-tree
    policy.deny(.read, at: ["sensors", "internal"])
    policy.allow(.all, at: ["users", identity ?? ""])
    if scopes.contains("config") {
        policy.allow([.write, .delete], at: ["config"], depth: 0)   // Only the node itself
    }
    return policy
}, onEvent: logger.log(securityEvent:))
```

The returned `HostedObservableStorage` must be retained for as long as the connection is used.
Storages can also be wrapped directly with `storage.authorized(by: policy, for: identity)`,
which works with any `Storage`, `ObservableStorage` or `Receiver`, also without a connection.

The rules work like subscription rules, and are evaluated by `PathRules` from SOIL:

- `read`, `write` and `delete` (`AccessOperation`) are permitted independently. Data sent to subscribers counts as a read.
- A rule applies to its path and all paths up to `depth` levels below it (`nil` covers the full sub-tree).
- The deepest path with an applicable rule decides, and for rules on the same path, the smaller depth takes precedence.
- Everything that isn't explicitly allowed is denied.

Denied parts of an operation are removed instead of rejecting the operation:

- Writes only store the permitted parts of a tree.
- Reads only return the permitted parts of a tree, including requests without samples, so the names of denied nodes aren't revealed.
  Denied reads return an empty tree, which looks the same as a path without data.
- Deletes are forwarded if the full region is permitted, and otherwise only delete the permitted nodes individually.
- Subscriptions can be made for any path, but subscribers only receive data which they are permitted to read.

Reads are filtered before the hosted storage creates the responses, so the remote side always receives complete responses and never waits for a timeout.
Each fully or partially denied operation is reported as `SecurityEvent.accessDenied`.

## License

This repository is provided under the [MIT license](LICENSE.txt).

## Contributing

Contributions to this project are welcome.
You may open issues, fix or expand documentation, provide new functionality or create more and better tests.
If you have a minor contribution you can open a pull request right away.
For any major contribution please open an issue first or discuss with the repository maintainer.
