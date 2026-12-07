import Foundation
import Soil

/**
 Holds elements until it is released, and then forwards them in order, followed by all further elements.

 Used to keep messages or frames that arrive before their receiver is ready.
 */
final class HeldRelay<Element: Sendable>: @unchecked Sendable {

    typealias Target = @Sendable (Element) -> any Request

    private let lock = NSLock()

    private var held: [Element] = []

    /// The target, once released
    private var target: Target?

    /// Indicate that held elements are being forwarded, so that new elements are queued behind them
    private var isForwarding = false

    /// Hold an element, or forward it if released
    func push(_ element: Element) -> any Request {
        let target: Target? = lock.withLock {
            guard let target, !isForwarding else {
                held.append(element)
                return nil
            }
            return target
        }
        return target?(element) ?? CompletedRequest()
    }

    /**
     Forward the held elements and all further elements to a target.

     Only the first call has an effect.
     - Returns: A request to wait until the held elements are forwarded
     */
    @discardableResult
    func release(to target: @escaping Target) -> any Request {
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
