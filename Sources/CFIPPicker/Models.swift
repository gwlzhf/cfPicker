import Foundation

// MARK: - 扫描结果行

struct ScanRow: Codable {
    var ip: String
    var loc: String
    var colo: String
    var ms: Int
    var err: String
    /// 扫描阶段是否拿到了 HTTP 响应（状态码 > 0）。
    /// 可选字段，兼容旧扫描缓存（旧缓存没有该键时按 nil 处理）。
    /// 部分 CF IP 能连通并代理目标域名，但 /cdn-cgi/trace 拿不到机房码，
    /// 这类节点靠 httpOK 仍计入可用（区域标为“未知”）。
    var httpOK: Bool?

    /// 扫描阶段：连通（拿到 HTTP 响应）即可用；机房码只是用于区域归类，非必需
    var reachable: Bool { err == "" && ms >= 0 && (colo != "" || (httpOK ?? false)) }
}

// MARK: - 端到端实测结果行

struct ResultRow: Identifiable, Hashable {
    let id = UUID()
    let regionCode: String   // HK / JP / KR / CA / SG / US / ?(未知)
    let colo: String         // 实际走的 CF 边缘机房代码（可多个，如 HKG/SIN）
    let ip: String
    let minConnectMs: Int
    let avgConnectMs: Int
    let maxConnectMs: Int
    let avgTotalMs: Int
    let downloadMBps: Double // 下载测速带宽（MB/s，未测为 0）
    let downloadBytes: Int   // 下载测速实际读取字节数
    let reach: Int           // 成功的轮数
    let rounds: Int          // 总轮数

    var regionText: String { regionLabel[regionCode] ?? regionCode }
}

// MARK: - 单次探测结果

struct ProbeOutcome {
    var ip: String
    var connectMs: Int = -1   // TCP+TLS 握手耗时
    var totalMs: Int = -1     // 到拿到响应的时间
    var statusCode: Int = 0   // 0 表示没有 HTTP 响应
    var colo: String = ""
    var loc: String = ""
    var body: Data = Data()   // HTTP 响应体原始字节（DoH 场景为 DNS 应答报文）
    var error: String = ""

    /// 端到端：拿到了任何 HTTP 响应（即使 403 也算链路通）
    var isSuccess: Bool { error.isEmpty && statusCode > 0 }
    /// 扫描：连上且拿到机房代码
    var reachable: Bool { error.isEmpty && statusCode > 0 && !colo.isEmpty }
}
