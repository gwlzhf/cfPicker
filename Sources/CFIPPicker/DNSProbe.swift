import Foundation
import Network

/// UDP:53 纯 DNS 探测（无 DoH 的服务商用）。
/// 注意：国内 ISP 常对 UDP:53 做透明劫持，所有地址都会“秒回”，RTT 仅作参考。
final class DNSUDPProbe: @unchecked Sendable {
    struct Result {
        var ip: String
        var rttMs: Int
        var answers: Int
        var raw: Data = Data()   // 原始 DNS 应答报文
        var error: String
    }

    private let ip: String
    private let query: Data
    private let queue: DispatchQueue
    private let start = DispatchTime.now()
    private var conn: NWConnection?
    private var continuation: CheckedContinuation<Result, Never>?
    private var timer: DispatchSourceTimer?
    private var done = false

    init(ip: String, query: Data) {
        self.ip = ip
        self.query = query
        self.queue = DispatchQueue(label: "cfp.udp.\(ip)", qos: .utility)
    }

    func run() async -> Result {
        await withCheckedContinuation { (cont: CheckedContinuation<Result, Never>) in
            continuation = cont
            let params = NWParameters.udp
            params.allowLocalEndpointReuse = true
            let c = NWConnection(host: .init(ip), port: .init(rawValue: 53)!, using: params)
            conn = c
            c.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    self.send()
                case .failed:
                    self.finish(Result(ip: self.ip, rttMs: -1, answers: 0, error: "udp failed"))
                default:
                    break
                }
            }
            c.start(queue: queue)

            let timer = DispatchSource.makeTimerSource(queue: queue)
            self.timer = timer
            timer.schedule(deadline: .now() + .seconds(4))
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                self.conn?.cancel()
                self.finish(Result(ip: self.ip, rttMs: -1, answers: 0, error: "timeout"))
            }
            timer.resume()
        }
    }

    private func send() {
        guard let c = conn else { return }
        c.send(content: query, completion: .contentProcessed { _ in
            self.receive()
        })
    }

    private func receive() {
        guard let c = conn else { return }
        c.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            let rtt = Int(DispatchTime.now().uptimeNanoseconds - self.start.uptimeNanoseconds) / 1_000_000
            if let data, !data.isEmpty {
                self.finish(Result(ip: self.ip, rttMs: rtt, answers: DNSWire.answerCount(data), raw: data,
                                   error: error == nil ? "" : "recv error"))
            } else {
                self.finish(Result(ip: self.ip, rttMs: -1, answers: 0,
                                   error: error?.localizedDescription ?? "empty"))
            }
        }
    }

    private func finish(_ r: Result) {
        guard !done, let cont = continuation else { return }
        done = true
        timer?.setEventHandler {}
        timer?.cancel()
        timer = nil
        conn?.cancel()
        conn = nil
        continuation = nil
        cont.resume(returning: r)
    }
}
