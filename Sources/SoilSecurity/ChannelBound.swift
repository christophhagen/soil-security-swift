import Foundation

/**
 A connection with a channel binding, which is used automatically when the connection is authenticated.

 Implemented by encrypted connections, so that the authentication can bind its proofs to the encryption,
 without depending on the encryption module.
 */
package protocol ChannelBound: AnyObject {

    /// A secret value which is unique to the connection, and identical on both sides
    var channelBinding: Data { get }
}
