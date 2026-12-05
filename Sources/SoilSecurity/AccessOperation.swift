/**
 An operation which a connected component performs on the data of a path.

 Operations are authorized independently, so permitting `write` does not imply `read` or `delete`.

 Subscriptions are not restricted, since they only select data which is sent to the component,
 and sent data is restricted by the ``read`` operation.
 */
public enum AccessOperation: String, Sendable, Hashable, CaseIterable {

    /// Request data (`read` messages), and receive data (responses and subscription updates)
    case read

    /// Send data to store it (`data` messages)
    case write

    /// Delete data (`delete` messages)
    case delete
}

extension Set where Element == AccessOperation {

    /// All access operations
    public static var all: Self {
        Set(AccessOperation.allCases)
    }
}
