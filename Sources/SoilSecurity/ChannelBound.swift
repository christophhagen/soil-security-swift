import Foundation

/**
 A connection with a channel binding, which is used automatically when the connection is authenticated.

 Implemented by encrypted connections, so that the authentication can bind its proofs to the encryption,
 without depending on the encryption module.
 Other encrypted transports can implement it to provide their own binding, e.g. a TLS connection
 with a value from its keying material exporter (RFC 9266).
 */
public protocol ChannelBound {

    /// A secret value which is unique to the connection, and identical on both sides
    var channelBinding: Data { get }
}
