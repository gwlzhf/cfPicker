import Foundation
import Network
import Security

struct ProbeSettings {
    var ip: String
    var port: UInt16
    var sni: String                 // TLS SNI（扫描时用 www.cloudflare.com，实测时用目标域名）
    var request: Data
    var connectTimeoutMs: Int
    var readTimeoutMs: Int
    /// true: 读到 HTTP 头结束即停（端到端实测，避免下载 body）
    /// false: 读满整个响应或连接关闭（扫描 cdn-cgi/trace，body 很小）
    var stopAtHeaders: Bool
    /// true: 不要求响应带 colo（DNS 服务的 DoH 响应没有 cf-ray/colo，别判为 noloc）
    var skipColoCheck: Bool = false
}

/// 单次原始 HTTPS 探测：连接指定 IP，用 Network.framework 建 TLS 会话，
/// 以指定 SNI 发 HTTP 请求，测握手耗时 + 解析响应。等效于 PowerShell 里的
/// TcpClient + SslStream(AuthenticateAsClient) 或 curl --resolve。
enum ProbeRunner {
    static func run(_ s: ProbeSettings) async -> ProbeOutcome {
        let session = ProbeSession(s)
        return await session.run()
    }
}

/// 一次探测的完整状态机。Network.framework 的回调都在并发执行，
/// 用 @unchecked Sendable 类持有可变状态，回调里通过 [weak self] 访问。
final class ProbeSession: @unchecked Sendable {
    private let settings: ProbeSettings
    private let queue: DispatchQueue
    private let start = DispatchTime.now()

    private var connection: NWConnection?
    private var continuation: CheckedContinuation<ProbeOutcome, Never>?
    private var buffer = Data()
    private var connectMs = -1
    private var finished = false
    private var timer: DispatchSourceTimer?

    init(_ s: ProbeSettings) {
        self.settings = s
        self.queue = DispatchQueue(label: "cfp.\(s.ip)", qos: .utility)
    }

    func run() async -> ProbeOutcome {
        await withCheckedContinuation { (cont: CheckedContinuation<ProbeOutcome, Never>) in
            continuation = cont
            startConnection()
        }
    }

    private func startConnection() {
        let s = settings
        let tlsOptions = NWProtocolTLS.Options()
        s.sni.withCString { c in
            sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, c)
        }
        // 与 PowerShell 一致：跳过证书校验（对任意 IP 直连目标域名时证书名不匹配）
        sec_protocol_options_set_verify_block(tlsOptions.securityProtocolOptions, { _, _, complete in
            complete(true)
        }, .global())

        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = 10
        let params = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        params.allowLocalEndpointReuse = true
        params.allowFastOpen = false

        let port = NWEndpoint.Port(rawValue: s.port)!
        let conn = NWConnection(host: NWEndpoint.Host(s.ip), port: port, using: params)
        connection = conn

        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                self.connectMs = self.msSinceStart()
                self.readLoop()
                conn.send(content: s.request, completion: .contentProcessed { _ in })
            case .failed:
                self.finish(ProbeOutcome(ip: s.ip, connectMs: self.connectMs,
                                         totalMs: self.msSinceStart(), error: "connect failed"))
            case .cancelled:
                self.finish(ProbeOutcome(ip: s.ip, connectMs: self.connectMs, error: "cancelled"))
            default:
                break
            }
        }

        conn.start(queue: queue)

        let timeoutMs = s.connectTimeoutMs + s.readTimeoutMs + 2000
        let timer = DispatchSource.makeTimerSource(queue: queue)
        self.timer = timer
        timer.schedule(deadline: .now() + .milliseconds(timeoutMs))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.connection?.cancel()
            self.finish(ProbeOutcome(ip: s.ip, connectMs: self.connectMs,
                                     totalMs: self.msSinceStart(), error: "timeout"))
        }
        timer.resume()
    }

    private func readLoop() {
        guard let conn = connection else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.buffer.append(data)
            }
            // 防御：响应异常巨大时截断
            if self.buffer.count > 128 * 1024 {
                self.finish(self.parseCurrent())
                return
            }
            if self.settings.stopAtHeaders, self.buffer.range(of: Data("\r\n\r\n".utf8)) != nil {
                self.finish(self.parseCurrent())
                return
            }
            if error != nil {
                self.finish(self.parseCurrent())
            } else if isComplete {
                self.finish(self.parseCurrent())
            } else {
                self.readLoop()
            }
        }
    }

    private func parseCurrent() -> ProbeOutcome {
        ProbeParser.parse(buffer, ip: settings.ip, connectMs: connectMs, totalMs: msSinceStart(),
                          requiresColo: !settings.skipColoCheck)
    }

    private func msSinceStart() -> Int {
        Int(DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000
    }

    private func finish(_ outcome: ProbeOutcome) {
        guard !finished, let cont = continuation else { return }
        finished = true
        timer?.setEventHandler {}
        timer?.cancel()
        timer = nil
        connection?.cancel()
        connection = nil
        continuation = nil
        cont.resume(returning: outcome)
    }
}

// MARK: - 响应解析

enum ProbeParser {
    static func parse(_ data: Data, ip: String, connectMs: Int, totalMs: Int, requiresColo: Bool = true) -> ProbeOutcome {
        let text = String(decoding: data, as: UTF8.self)
        var out = ProbeOutcome(ip: ip, connectMs: connectMs, totalMs: totalMs)
        out.statusCode = statusCode(text)

        // 头与 body 分开（body 是 cdn-cgi/trace 的 key=value 文本，或 DoH 的 DNS 应答报文）
        let parts = text.components(separatedBy: "\r\n\r\n")
        let body = parts.count > 1 ? parts[1] : ""
        // 保留原始 body 字节（DoH 场景要按二进制解析 DNS 应答，不能走 UTF-8 文本）
        if let range = data.range(of: Data("\r\n\r\n".utf8)) {
            out.body = data.subdata(in: range.upperBound..<data.endIndex)
        }
        if let c = field(body, "colo"), !c.isEmpty { out.colo = c }
        if let l = field(body, "loc"), !l.isEmpty { out.loc = l }
        if out.colo.isEmpty {
            // 端到端场景：body 不是 trace，从 cf-ray 头取机房代码
            if let c = rayColo(text) { out.colo = c; out.loc = c }
        } else if out.loc.isEmpty {
            out.loc = out.colo
        }
        if requiresColo, out.colo.isEmpty, out.error.isEmpty, out.statusCode > 0 {
            out.error = "noloc"
        }
        return out
    }

    /// 解析 "HTTP/1.1 200 OK" 的状态码
    static func statusCode(_ text: String) -> Int {
        guard let first = text.split(whereSeparator: \.isNewline).first else { return 0 }
        let parts = first.split(separator: " ")
        guard parts.count >= 2, let code = Int(parts[1]) else { return 0 }
        return code
    }

    /// 从 body 文本提取 `field=value` 的第一行
    static func field(_ text: String, _ name: String) -> String? {
        let prefix = name + "="
        for line in text.split(whereSeparator: \.isNewline) {
            let l = line.trimmingCharacters(in: .whitespacesAndNewlines)
            if l.hasPrefix(prefix) {
                return String(l.dropFirst(prefix.count)).trimmingCharacters(in: .whitespaces)
            }
        }
        return nil
    }

    /// 从 cf-ray 响应头提取机房代码（形如 `cf-ray: 1a2b3c...-HKG`）
    static func rayColo(_ text: String) -> String? {
        for line in text.split(whereSeparator: \.isNewline) {
            if line.lowercased().hasPrefix("cf-ray:") {
                let value = String(line.dropFirst("cf-ray:".count)).trimmingCharacters(in: .whitespaces)
                let comps = value.split(separator: "-")
                if let last = comps.last {
                    let code = String(last).trimmingCharacters(in: .whitespaces)
                    if (3...6).contains(code.count), code.allSatisfy({ $0.isLetter || $0.isNumber }) {
                        return code.uppercased()
                    }
                }
            }
        }
        return nil
    }
}

// MARK: - 下载速度测速

struct SpeedSettings {
    var ip: String
    var port: UInt16
    var sni: String                 // 测速地址的 SNI（speed.cloudflare.com）
    var request: Data
    var durationMs: Int             // 测速窗口（读取时长，毫秒）
    var maxBytes: Int               // 测速文件大小上限
    var connectTimeoutMs: Int
}

struct SpeedResult {
    var ip: String
    var mbitps: Double = 0              // 带宽（Mbps）
    var mbytesps: Double = 0            // 带宽（MB/s）
    var bytes: Int = 0                  // 实际读取字节数
    var err: String = ""
    var ok: Bool { err.isEmpty && bytes > 0 }
}

enum SpeedProbe {
    /// 从 speed.cloudflare.com 下载测速文件，测该 IP 在指定窗口内的真实带宽。
    /// 与 CloudflareSpeedTest 的下载测速思路一致：用真实 HTTP 下载衡量吞吐，而非只看延迟。
    static func run(_ s: SpeedSettings) async -> SpeedResult {
        let session = SpeedSession(s)
        return await session.run()
    }
}

final class SpeedSession: @unchecked Sendable {
    private let settings: SpeedSettings
    private let queue: DispatchQueue
    private let start = DispatchTime.now()
    private var connection: NWConnection?
    private var continuation: CheckedContinuation<SpeedResult, Never>?
    private var buffer = Data()
    private var bytesRead = 0
    private var inHeaders = true
    private var bodyStartMs = 0
    private var finished = false
    private var timer: DispatchSourceTimer?

    init(_ s: SpeedSettings) {
        self.settings = s
        self.queue = DispatchQueue(label: "cfp.speed.\(s.ip)", qos: .userInitiated)
    }

    func run() async -> SpeedResult {
        await withCheckedContinuation { (cont: CheckedContinuation<SpeedResult, Never>) in
            continuation = cont
            startConnection()
        }
    }

    private func startConnection() {
        let s = settings
        let tlsOptions = NWProtocolTLS.Options()
        s.sni.withCString { c in
            sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, c)
        }
        sec_protocol_options_set_verify_block(tlsOptions.securityProtocolOptions, { _, _, complete in
            complete(true)
        }, .global())
        let tcpOptions = NWProtocolTCP.Options()
        tcpOptions.noDelay = true
        tcpOptions.connectionTimeout = 10
        let params = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        params.allowLocalEndpointReuse = true
        params.allowFastOpen = false
        let port = NWEndpoint.Port(rawValue: s.port)!
        let conn = NWConnection(host: NWEndpoint.Host(s.ip), port: port, using: params)
        connection = conn
        conn.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                conn.send(content: s.request, completion: .contentProcessed { _ in })
                self.readLoop()
            case .failed:
                self.finish(SpeedResult(ip: s.ip, err: "connect failed"))
            case .cancelled:
                self.finish(SpeedResult(ip: s.ip, err: "cancelled"))
            default:
                break
            }
        }
        conn.start(queue: queue)

        let timeoutMs = s.connectTimeoutMs + s.durationMs + 2000
        let timer = DispatchSource.makeTimerSource(queue: queue)
        self.timer = timer
        timer.schedule(deadline: .now() + .milliseconds(timeoutMs))
        timer.setEventHandler { [weak self] in
            guard let self else { return }
            self.connection?.cancel()
            self.finish(self.result(err: "timeout"))
        }
        timer.resume()
    }

    private func readLoop() {
        guard let conn = connection else { return }
        conn.receive(minimumIncompleteLength: 1, maximumLength: 128 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty { self.buffer.append(data) }
            if self.inHeaders {
                guard let range = self.buffer.range(of: Data("\r\n\r\n".utf8)) else {
                    if error != nil || isComplete {
                        self.finish(self.result(err: "no response"))
                    } else {
                        self.readLoop()
                    }
                    return
                }
                let head = String(decoding: self.buffer[..<range.lowerBound], as: UTF8.self)
                self.buffer.removeSubrange(...range.upperBound)
                self.inHeaders = false
                self.bodyStartMs = self.msSinceStart()
                let code = ProbeParser.statusCode(head)
                if !(200..<300).contains(code) {
                    self.finish(self.result(err: code > 0 ? "http \(code)" : "bad status"))
                    return
                }
            }
            // body 阶段：累计字节，按测速窗口/文件大小收尾
            self.bytesRead += self.buffer.count
            self.buffer.removeAll(keepingCapacity: true)
            let elapsed = max(self.msSinceStart() - self.bodyStartMs, 0)
            if elapsed >= self.settings.durationMs || self.bytesRead >= self.settings.maxBytes {
                self.finish(self.result(err: ""))
                return
            }
            if error != nil || isComplete {
                self.finish(self.result(err: ""))
            } else {
                self.readLoop()
            }
        }
    }

    private func result(err: String) -> SpeedResult {
        let window = max(msSinceStart() - bodyStartMs, 1)
        let mbytes = Double(bytesRead) / (1024 * 1024)
        let mbytesps = mbytes / (Double(window) / 1000.0)
        return SpeedResult(ip: settings.ip, mbitps: mbytesps * 8, mbytesps: mbytesps,
                           bytes: bytesRead, err: err)
    }

    private func msSinceStart() -> Int {
        Int(DispatchTime.now().uptimeNanoseconds - start.uptimeNanoseconds) / 1_000_000
    }

    private func finish(_ r: SpeedResult) {
        guard !finished, let cont = continuation else { return }
        finished = true
        timer?.setEventHandler {}
        timer?.cancel()
        timer = nil
        connection?.cancel()
        connection = nil
        continuation = nil
        cont.resume(returning: r)
    }
}
