import Foundation

/// GitHub 一键加速：对常用 GitHub 域名做「解析 → 逐个直连实测 → 每域名挑最快可达 IP」，
/// 产出可直接追加到 /etc/hosts 的配置块。GitHub 主站/资产域名被墙或限速，DNS 换不换没用，
/// 只有把可连通的 IP 固定到 hosts 才有效。
enum GitHubPreset {
    /// 覆盖页面、API、Gist、raw 下载、压缩包、Release 资产、静态资源、头像、图片
    static let domains: [String] = [
        "github.com",
        "api.github.com",
        "gist.github.com",
        "raw.githubusercontent.com",
        "codeload.github.com",
        "objects.githubusercontent.com",
        "github.githubassets.com",
        "avatars.githubusercontent.com",
        "user-images.githubusercontent.com",
        "private-user-images.githubusercontent.com",
        "github-status.com",
    ]
}

struct GitHubHostRow: Identifiable {
    let id = UUID()
    let domain: String
    let ip: String
    let connectMs: Int
    let totalMs: Int
    let status: Int
    let ok: Bool
}

struct GitHubScanResult {
    var rows: [GitHubHostRow] = []
    var failedDomains: [String] = []
}

enum GitHubRunner {
    /// 逐域名解析 → 对每个解析 IP 直连 TLS(SNI=域名) 实测 → 每域名取连接最快的可达 IP
    static func run(domains: [String],
                    connectTimeoutMs: Int,
                    readTimeoutMs: Int,
                    maxConcurrency: Int,
                    isCancelled: @escaping @Sendable () -> Bool,
                    onProgress: @escaping @Sendable (Int, Int) -> Void) async -> GitHubScanResult {

        // [1] 解析所有域名，收集 (域名, IP) 候选
        var candidates: [(domain: String, ip: String)] = []
        var failed: [String] = []
        for d in domains {
            let chain = await DNSResolver.resolveChain(d)
            let ips = chain.aRecords
            if ips.isEmpty {
                failed.append(d)
            } else {
                for ip in ips where !candidates.contains(where: { $0.domain == d && $0.ip == ip }) {
                    candidates.append((d, ip))
                }
            }
        }

        // [2] 并发直连实测每个 (域名, IP)
        let counter = Counter()
        let total = candidates.count
        let keys = candidates.map { "\($0.domain)\t\($0.ip)" }
        let raw = await WorkerPool.map(keys, concurrency: maxConcurrency, isCancelled: isCancelled, onItem: { _ in
            let n = counter.increment()
            onProgress(n, total)
        }) { key in
            let parts = key.split(separator: "\t")
            let domain = String(parts[0])
            let ip = String(parts[1])
            let req = Data("GET / HTTP/1.1\r\nHost: \(domain)\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".utf8)
            let o = await ProbeRunner.run(ProbeSettings(
                ip: ip, port: 443, sni: domain,
                request: req,
                connectTimeoutMs: connectTimeoutMs,
                readTimeoutMs: readTimeoutMs,
                stopAtHeaders: true,
                skipColoCheck: true))
            return GitHubHostRow(domain: domain, ip: ip, connectMs: o.connectMs, totalMs: o.totalMs,
                                 status: o.statusCode, ok: o.statusCode > 0 && o.error.isEmpty)
        }
        if isCancelled() { return GitHubScanResult(failedDomains: failed) }

        // [3] 每个域名挑连接最快的可达 IP
        var best: [String: GitHubHostRow] = [:]
        for r in raw where r.ok {
            if let cur = best[r.domain] {
                if r.connectMs < cur.connectMs { best[r.domain] = r }
            } else {
                best[r.domain] = r
            }
        }
        var result = GitHubScanResult()
        for d in domains {
            if let r = best[d] {
                result.rows.append(r)
            } else if !failed.contains(d) {
                failed.append(d)   // 有解析但探测全失败（被墙/超时）
            }
        }
        result.failedDomains = failed
        return result
    }
}
