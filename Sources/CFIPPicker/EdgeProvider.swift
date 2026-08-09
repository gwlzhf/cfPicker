import Foundation

/// 边缘服务商（域名优选时用哪家的 IP 段来扫）。
/// - auto：自动检测域名挂在哪家；
/// - cloudflare / fastly / google：有官方公开 IP 段 API，可全量优选；
/// - 其余（阿里云/腾讯云/AWS/Azure/未知）：无公开 IP 段，退化为只测域名当前解析出的 IP。
enum EdgeSource: String, CaseIterable, Identifiable {
    case auto = "自动检测"
    case cloudflare = "Cloudflare"
    case fastly = "Fastly"
    case google = "Google"
    case alibaba = "阿里云"
    case tencent = "腾讯云"
    case aws = "AWS CloudFront"
    case azure = "Azure"
    case resolved = "当前解析"
    case unknown = "未知"

    var id: String { rawValue }

    /// 是否有官方公开的 IP 段可供全量扫描
    var hasPublicRanges: Bool {
        switch self {
        case .cloudflare, .fastly, .google: return true
        default: return false
        }
    }
}

/// 服务商智能识别结果
struct EdgeDetection {
    var source: EdgeSource = .unknown
    var evidence: String = ""        // 判断依据
    var cnameChain: [String] = []
    var aRecords: [String] = []
    var summary: String {
        "识别为 \(source.rawValue)（\(evidence)）"
    }
}

enum EdgeProviders {
    /// CNAME 后缀 → 服务商指纹
    static let cnameFingerprints: [(source: EdgeSource, suffixes: [String])] = [
        (.cloudflare, ["cloudflare.net", "cloudflare.com", "cfcdn.net"]),
        (.fastly, ["fastly.net", "fastlylb.net", "fastlylb.com"]),
        (.google, ["googleusercontent.com", "googledomains.com", "googlesyndication.com", ".goog"]),
        (.alibaba, ["alicdn.com", "aliyuncs.com"]),
        (.tencent, ["dnsv1.com", "qcloud.com", "tencent-cloud.net", "myqcloud.com", "tdns.net.cn"]),
        (.aws, ["cloudfront.net"]),
        (.azure, ["azureedge.net", "trafficmanager.net", "azurefd.net"]),
    ]

    /// 智能判断域名挂在哪家边缘服务商。
    /// 判据优先级：CNAME 后缀 → 解析 IP 落在哪家公开段 → 响应头。
    static func detect(_ domain: String) async -> EdgeDetection {
        var det = EdgeDetection()
        let chain = await DNSResolver.resolveChain(domain)
        det.cnameChain = chain.cnameChain
        det.aRecords = chain.aRecords

        // 1) CNAME 后缀匹配（CDN 域名几乎都走 CNAME，最可靠）
        for (source, suffixes) in cnameFingerprints {
            if let target = chain.cnameChain.first(where: { t in
                let low = t.lowercased()
                return suffixes.contains { low.contains($0) }
            }) {
                det.source = source
                det.evidence = "CNAME → \(target)"
                return det
            }
        }

        // 2) 解析 IP 落在哪家公开段（直连 A 记录到边缘的域名走这里）
        if !chain.aRecords.isEmpty {
            async let cf = (try? CFNet.fetchIPv4CIDRs()) ?? []
            async let fl = (try? CFNet.fetchFastlyCIDRs()) ?? []
            async let gg = (try? CFNet.fetchGoogleCIDRs()) ?? []
            let pools: [(EdgeSource, [String])] = [
                (.cloudflare, await cf),
                (.fastly, await fl),
                (.google, await gg),
            ]
            for (source, cidrs) in pools {
                for ip in chain.aRecords where CFNet.ipv4(ip, inCIDRs: cidrs) {
                    det.source = source
                    det.evidence = "解析 IP \(ip) 落在 \(source.rawValue) 段内"
                    return det
                }
            }
        }

        // 3) 响应头匹配（尽力而为）
        if let (source, h) = await headerEvidence(domain) {
            det.source = source
            det.evidence = h
            return det
        }

        det.source = .unknown
        det.evidence = chain.aRecords.isEmpty
            ? "域名解析失败"
            : "解析 \(chain.aRecords.joined(separator: ","))，未匹配已知服务商段"
        return det
    }

    /// 从响应头识别（CF-Ray / Fastly X-Served-By / Google GFE / 阿里 Tengine / Azure / CloudFront）
    private static func headerEvidence(_ domain: String) async -> (EdgeSource, String)? {
        guard let url = URL(string: "https://\(domain)/") else { return nil }
        var req = URLRequest(url: url)
        req.httpMethod = "HEAD"
        req.timeoutInterval = 6
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = 6
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        guard let (_, resp) = try? await session.data(for: req),
              let http = resp as? HTTPURLResponse else { return nil }
        let h = http.allHeaderFields
        if h["CF-Ray"] != nil { return (.cloudflare, "响应头 CF-Ray") }
        if let v = h["X-Served-By"] as? String, !v.isEmpty { return (.fastly, "响应头 X-Served-By: \(v)") }
        if h["X-Azure-Ref"] != nil { return (.azure, "响应头 X-Azure-Ref") }
        if h["X-Amz-Cf-Id"] != nil { return (.aws, "响应头 X-Amz-Cf-Id") }
        if let s = h["Server"] as? String {
            let low = s.lowercased()
            if low.contains("fastly") { return (.fastly, "Server: \(s)") }
            if low.contains("gfe") || low.contains("gws") { return (.google, "Server: \(s)") }
            if low.contains("tengine") { return (.alibaba, "Server: \(s)") }
            if low.contains("tencent") || low.contains("qcloud") { return (.tencent, "Server: \(s)") }
        }
        if let s = h["X-Cache"] as? String, s.lowercased().contains("alicdn") {
            return (.alibaba, "X-Cache: \(s)")
        }
        return nil
    }
}
