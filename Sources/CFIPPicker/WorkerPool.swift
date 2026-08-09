import Foundation

/// 线程安全的取消标记
final class CancelFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var cancelled = false

    var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    func cancel() {
        lock.lock(); defer { lock.unlock() }
        cancelled = true
    }
}

/// 线程安全的计数器（用于进度上报）
final class Counter: @unchecked Sendable {
    private let lock = NSLock()
    private var value = 0

    var count: Int {
        lock.lock(); defer { lock.unlock() }
        return value
    }

    @discardableResult
    func increment(by n: Int = 1) -> Int {
        lock.lock(); defer { lock.unlock() }
        value += n
        return value
    }
}

/// 并发工作队列（固定数量的 worker 串行取任务）
private actor WorkQueue {
    private let items: [String]
    private var index = 0

    init(_ items: [String]) {
        self.items = items
    }

    func next() -> String? {
        guard index < items.count else { return nil }
        defer { index += 1 }
        return items[index]
    }
}

enum WorkerPool {
    /// 并发处理 items，返回每个 item 的结果（顺序不保证）。
    /// - Parameters:
    ///   - onItem: 每处理完一个 item 回调一次累计完成数（在 worker 线程同步调用，注意节流）
    static func map<T>(_ items: [String],
                       concurrency: Int,
                       isCancelled: @escaping @Sendable () -> Bool,
                       onItem: (@Sendable (Int) -> Void)? = nil,
                       _ body: @escaping @Sendable (String) async -> T) async -> [T] {
        guard !items.isEmpty else { return [] }
        let queue = WorkQueue(items)
        let workers = min(concurrency, items.count)
        let counter = Counter()
        return await withTaskGroup(of: [T].self, returning: [T].self) { group in
            for _ in 0..<workers {
                group.addTask {
                    var out: [T] = []
                    while !isCancelled(), let item = await queue.next() {
                        out.append(await body(item))
                        let n = counter.increment()
                        onItem?(n)
                    }
                    return out
                }
            }
            var all: [T] = []
            for await chunk in group {
                all.append(contentsOf: chunk)
            }
            return all
        }
    }
}
