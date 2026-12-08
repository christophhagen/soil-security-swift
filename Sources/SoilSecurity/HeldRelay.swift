import Foundation
import Soil

/**
 Holds elements until it is released, and then forwards them in order, followed by all further elements.

 Used to keep messages or frames that arrive before their receiver is ready.
 The total size of the elements held before the relay is released can be limited,
 so that a remote side can't occupy unlimited memory.
 */
package final class HeldRelay<Element: Sendable>: @unchecked Sendable {

    package typealias Target = @Sendable (Element) -> any Request

    private let lock = NSLock()

    private var held: [Element] = []

    /// The target, once released
    private var target: Target?

    /// Indicate that held elements are being forwarded, so that new elements are queued behind them
    private var isForwarding = false

    /// The maximum total size of the elements held before the relay is released
    private let limit: Int

    /// Determines the size of an element
    private let size: @Sendable (Element) -> Int

    /// The total size of the elements held before the relay was released
    private var heldSize = 0

    /**
     Create a relay, which holds all elements until released.
     - Parameter limit: The maximum total size of the elements held before the relay is released
     - Parameter size: Determines the size of an element, e.g. its number of bytes
     */
    package init(limit: Int = .max, size: @escaping @Sendable (Element) -> Int = { _ in 0 }) {
        self.limit = limit
        self.size = size
    }

    /**
     Hold an element, or forward it if released.
     - Returns: The request of the target, or `nil` if the element was dropped, since it exceeds the limit of held elements
     */
    package func push(_ element: Element) -> (any Request)? {
        // Only computed if needed, since the size may be expensive to determine
        let elementSize = lock.withLock { target == nil } ? size(element) : 0
        let result: (target: Target?, isDropped: Bool) = lock.withLock {
            guard let target, !isForwarding else {
                if self.target == nil {
                    guard elementSize <= limit - heldSize else {
                        return (nil, true)
                    }
                    heldSize += elementSize
                }
                held.append(element)
                return (nil, false)
            }
            return (target, false)
        }
        if result.isDropped {
            return nil
        }
        return result.target?(element) ?? CompletedRequest()
    }

    /**
     Forward the held elements and all further elements to a target.

     Only the first call has an effect.
     - Returns: A request to wait until the held elements are forwarded
     */
    @discardableResult
    package func release(to target: @escaping Target) -> any Request {
        let isForwarding = lock.withLock {
            guard self.target == nil else {
                return false
            }
            self.target = target
            self.isForwarding = !held.isEmpty
            return self.isForwarding
        }
        guard isForwarding else {
            return CompletedRequest()
        }
        return AsyncRequest { await self.forwardHeld() }
    }

    private func forwardHeld() async {
        while true {
            let next: (target: Target, element: Element)? = lock.withLock {
                guard let target, !held.isEmpty else {
                    isForwarding = false
                    return nil
                }
                return (target, held.removeFirst())
            }
            guard let next else {
                return
            }
            await next.target(next.element).wait()
        }
    }
}
