import Foundation

struct PipelineConfig {
    var domain: String
    var port: Int
    var edgeSource: EdgeSource = .cloudflare   // 用哪家的 IP 段来扫（域名优选）
    var resolvedIPs: [String] = []             // edgeSource == .resolved 时直接用的候选 IP
    var regions: [String]          // 按 UI 展示顺序
    var topN: Int                  // 每区域/全局取延迟最低的候选数
    var verifyRounds: Int          // 端到端每 IP 验证轮数
    var scanThrottle: Int          // 扫描并发
    var e2eThrottle: Int           // 端到端并发（别太大，避免触发限流）
    var maxProbe: Int              // 0=全部；>0 只扫前 N 个（快速测试）
    var maxScanIPs: Int = 5000     // 候选 IP 扫描上限（Google 等公开段巨大，防止全量扫太慢）
    var samplesPer24: Int = 1      // 每个 /24 采样候选数（CloudflareSpeedTest 思路：不再只扫 .1）
    var scanIPv6: Bool = false     // 是否同时扫描 Cloudflare IPv6 段
    var speedTestSeconds: Int = 0  // 下载测速窗口秒数，0=关闭（借鉴 CloudflareSpeedTest 测带宽）
    var speedTestBytes: Int = 200_000_000 // 测速文件大小（speed.cloudflare.com /__down?bytes=N）
    var rescan: Bool               // true 强制重扫，false 复用缓存
    var connectTimeoutMs: Int
    var readTimeoutMs: Int
    var scanCacheURL: URL
}

enum PipelineEvent {
    case phase(String)                          // 当前阶段
    case log(String)                            // 日志行
    case scanProgress(scanned: Int, total: Int, reachable: Int)
    case e2eProgress(done: Int, total: Int)
    case speedProgress(done: Int, total: Int)   // 下载测速进度
    case resultRows([ResultRow])                // 最终结果（已排序）
    case failed(String)
}

enum Pipeline {
    static func run(_ cfg: PipelineConfig,
                    isCancelled: @escaping @Sendable () -> Bool,
                    emit: @escaping @Sendable @MainActor (PipelineEvent) -> Void) async {

        if cfg.edgeSource == .auto {
            await emit(.failed("服务商未确定（请先自动检测或手动选择 IP 来源）"))
            return
        }
        let isCF = cfg.edgeSource == .cloudflare

        var scanRows: [ScanRow]

        // ---------- [1] 拉取 IP 列表 + [2] 扫描（或复用缓存） ----------
        // 扫描缓存只对 Cloudflare 有效（各家 IP 段不同）
        if isCF, !cfg.rescan, let cached = loadScanCache(cfg.scanCacheURL), !cached.isEmpty {
            await emit(.phase("复用上次扫描缓存 ..."))
            await emit(.log("已缓存扫描结果 \(cached.count) 条（勾选“重新扫描”可强制重扫）"))
            scanRows = cached
        } else {
            await emit(.phase("[1/2] 拉取 \(cfg.edgeSource.rawValue) IP 列表 ..."))
            var probeIps: [String]
            if !cfg.edgeSource.hasPublicRanges {
                probeIps = cfg.resolvedIPs
                await emit(.log("\(cfg.edgeSource.rawValue) 无公开 IP 段，仅测当前解析候选 \(probeIps.count) 个"))
            } else {
                var v4c = 0, v6c = 0
                do {
                    var v4: [String] = []
                    var v6: [String] = []
                    switch cfg.edgeSource {
                    case .cloudflare:
                        let (v4list, v6list) = try await CFNet.fetchCloudflareCIDRs()
                        v4c = v4list.count; v6c = v6list.count
                        v4 = CFNet.expandCIDRs(v4list, samplesPer24: cfg.samplesPer24)
                        if cfg.scanIPv6 {
                            v6 = CFNet.expandIPv6CIDRs(v6list, samplesPer: cfg.samplesPer24 * 4)
                        }
                    case .fastly:
                        let list = try await CFNet.fetchFastlyCIDRs()
                        v4c = list.count
                        v4 = CFNet.expandCIDRs(list, samplesPer24: cfg.samplesPer24)
                    case .google:
                        let list = try await CFNet.fetchGoogleCIDRs()
                        v4c = list.count
                        v4 = CFNet.expandCIDRs(list, samplesPer24: cfg.samplesPer24)
                    default:
                        break
                    }
                    probeIps = v4 + v6
                } catch {
                    await emit(.failed(error.localizedDescription))
                    return
                }
                if probeIps.count > cfg.maxScanIPs {
                    let full = probeIps.count
                    probeIps = Array(probeIps.prefix(cfg.maxScanIPs))
                    await emit(.log("候选 IP 过多（共 \(full) 个），本次仅探测前 \(cfg.maxScanIPs) 个，可在“候选上限”调整"))
                }
                await emit(.log("IPv4 段 \(v4c) 个 → 候选 \(probeIps.filter { !$0.contains(":") }.count) 个；IPv6 段 \(v6c) 个 → 候选 \(probeIps.filter { $0.contains(":") }.count) 个（每 /24 采样 \(cfg.samplesPer24)）"))
            }

            if cfg.maxProbe > 0, probeIps.count > cfg.maxProbe {
                probeIps = Array(probeIps.prefix(cfg.maxProbe))
                await emit(.log("本次仅探测前 \(cfg.maxProbe) 个（快速测试）"))
            }

            await emit(.phase("[2/2] 并发扫描可用节点（并发=\(cfg.scanThrottle)）..."))
            let reachableCounter = Counter()
            // Cloudflare 扫 cdn-cgi/trace 拿机房；其他服务商直接 SNI=目标域名探测连通
            let scanReq: Data
            let scanSNI: String
            if isCF {
                scanReq = Data("GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".utf8)
                scanSNI = "www.cloudflare.com"
            } else {
                let hostHeader = cfg.port == 443 ? cfg.domain : "\(cfg.domain):\(cfg.port)"
                scanReq = Data("GET / HTTP/1.1\r\nHost: \(hostHeader)\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".utf8)
                scanSNI = cfg.domain
            }
            let total = probeIps.count
            let rows = await WorkerPool.map(probeIps, concurrency: cfg.scanThrottle, isCancelled: isCancelled, onItem: { n in
                if n % 100 == 0 {
                    Task { @MainActor in
                        emit(.scanProgress(scanned: n, total: total, reachable: reachableCounter.count))
                    }
                }
            }) { ip in
                let o = await ProbeRunner.run(ProbeSettings(
                    ip: ip, port: 443, sni: scanSNI,
                    request: scanReq,
                    connectTimeoutMs: cfg.connectTimeoutMs,
                    readTimeoutMs: cfg.readTimeoutMs,
                    stopAtHeaders: !isCF,
                    // 不再要求扫描响应必须带 colo：部分 CF IP 能连通但 /cdn-cgi/trace
                    // 拿不到机房码，这类节点记为 httpOK 仍可用，区域归入“未知”
                    skipColoCheck: true))
                let row = ScanRow(ip: ip, loc: o.loc, colo: o.colo, ms: o.connectMs, err: o.error,
                                  httpOK: o.statusCode > 0)
                if row.reachable {
                    _ = reachableCounter.increment()
                }
                return row
            }
            scanRows = rows
            if isCancelled() { return }
            await emit(.scanProgress(scanned: total, total: total, reachable: reachableCounter.count))
            if isCF {
                saveScanCache(scanRows, to: cfg.scanCacheURL)
            }
            await emit(.log("扫描完成：探测 \(scanRows.count) 个，可用 \(reachableCounter.count) 个"))
        }

        let reachable = scanRows.filter(\.reachable)
        await emit(.log("可用节点：\(reachable.count) 个"))
        if reachable.isEmpty {
            await emit(.failed("没有可用节点。请检查网络，或勾选“重新扫描”后重试。"))
            return
        }

        // ---------- [3] 选延迟最低的候选（CF 按区域；其他全局） ----------
        await emit(.phase(isCF ? "按区域选取延迟最低候选 ..." : "全局选取延迟最低候选 ..."))
        var candSet = Set<String>()
        var candList: [String] = []
        // 保留扫描阶段每个候选 IP 的区域/机房。
        // CF 是 anycast：端到端直连目标域名时所有 IP 都会落到本地最近的机房（cf-ray
        // 里往往清一色是同一个 colo），会把结果全部错标成同一个区域（如“全部美国”）。
        // 因此最终区域必须以扫描阶段（cdn-cgi/trace）测到的真实机房为准。
        var ipRegion: [String: String] = [:]
        var ipScanColo: [String: String] = [:]
        if isCF {
            for rc in cfg.regions {
                let pool = reachable
                    .filter { locRegionMap[$0.colo] == rc }
                    .sorted { $0.ms < $1.ms }
                    .prefix(cfg.topN)
                if pool.isEmpty {
                    await emit(.log("[提示] \(regionLabel[rc] ?? rc) 无可用节点（当前网络无法触达该机房）"))
                    continue
                }
                let lat = pool.map { "\($0.ms)" }.joined(separator: "/")
                await emit(.log("\(regionLabel[rc] ?? rc) 候选 \(pool.count) 个：\(lat)ms"))
                for r in pool where !candSet.contains(r.ip) {
                    candSet.insert(r.ip)
                    candList.append(r.ip)
                    ipRegion[r.ip] = rc
                    ipScanColo[r.ip] = r.colo
                }
            }
            // 未知区域池：连通但机房码缺失/不在映射里的节点（如欧洲 FRA、或 trace 拿不到 colo 的 IP）。
            // 借鉴 CloudflareSpeedTest：只要 TCP/HTTP 可达就纳入候选，不因拿不到机房码而丢弃。
            let unknownPool = reachable
                .filter { locRegionMap[$0.colo] == nil }
                .sorted { $0.ms < $1.ms }
                .prefix(cfg.topN)
            if !unknownPool.isEmpty {
                await emit(.log("未知区域候选 \(unknownPool.count) 个（连通但未识别机房，按延迟选入）"))
                for r in unknownPool where !candSet.contains(r.ip) {
                    candSet.insert(r.ip)
                    candList.append(r.ip)
                    ipRegion[r.ip] = "?"
                    ipScanColo[r.ip] = r.colo
                }
            }
        } else {
            let pool = reachable
                .sorted { $0.ms < $1.ms }
                .prefix(cfg.topN)
            let lat = pool.map { "\($0.ms)" }.joined(separator: "/")
            await emit(.log("\(cfg.edgeSource.rawValue) 全局最快候选 \(pool.count) 个：\(lat)ms"))
            for r in pool where !candSet.contains(r.ip) {
                candSet.insert(r.ip)
                candList.append(r.ip)
            }
        }
        if candList.isEmpty {
            await emit(.failed("所选区域均无候选，请换区域或重扫。"))
            return
        }
        await emit(.log("待实测候选：\(candList.count) 个"))

        // ---------- [4] 对目标域名端到端实测 ----------
        let totalTests = candList.count * cfg.verifyRounds
        await emit(.phase("对 \(cfg.domain):\(cfg.port) 端到端实测（\(candList.count) 候选 × \(cfg.verifyRounds) 轮 = \(totalTests) 次）..."))
        let hostHeader = cfg.port == 443 ? cfg.domain : "\(cfg.domain):\(cfg.port)"
        let e2eReq = Data("GET / HTTP/1.1\r\nHost: \(hostHeader)\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".utf8)
        // 展开为 候选 × 轮数 的扁平任务队列
        var e2eWork: [String] = []
        e2eWork.reserveCapacity(totalTests)
        for ip in candList {
            for _ in 0..<cfg.verifyRounds {
                e2eWork.append(ip)
            }
        }
        let doneCounter = Counter()
        let raw = await WorkerPool.map(e2eWork, concurrency: cfg.e2eThrottle, isCancelled: isCancelled, onItem: { n in
            Task { @MainActor in
                emit(.e2eProgress(done: doneCounter.count, total: totalTests))
            }
        }) { ip in
            let o = await ProbeRunner.run(ProbeSettings(
                ip: ip, port: UInt16(cfg.port), sni: cfg.domain,
                request: e2eReq,
                connectTimeoutMs: cfg.connectTimeoutMs,
                readTimeoutMs: cfg.readTimeoutMs,
                stopAtHeaders: true,
                skipColoCheck: !isCF))
            if ProcessInfo.processInfo.environment["CFP_VERBOSE"] != nil {
                print("e2e \(ip) status=\(o.statusCode) conn=\(o.connectMs) total=\(o.totalMs) colo=\(o.colo) err=\(o.error)")
            }
            _ = doneCounter.increment()
            return (ip: ip, o: o)
        }
        if isCancelled() { return }

        // ---------- [4.5] 下载测速（借鉴 CloudflareSpeedTest：真实 HTTP 下载测带宽） ----------
        var ipSpeed: [String: SpeedResult] = [:]
        if cfg.speedTestSeconds > 0 {
            await emit(.phase("对 \(candList.count) 个候选下载测速（窗口 \(cfg.speedTestSeconds)s）..."))
            let speedReq = Data("GET /__down?bytes=\(cfg.speedTestBytes) HTTP/1.1\r\nHost: speed.cloudflare.com\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".utf8)
            let speedCounter = Counter()
            let speedTotal = candList.count
            let speedRaw = await WorkerPool.map(candList, concurrency: min(cfg.e2eThrottle, 4), isCancelled: isCancelled, onItem: { _ in
                Task { @MainActor in
                    emit(.speedProgress(done: speedCounter.count, total: speedTotal))
                }
            }) { ip in
                let r = await SpeedProbe.run(SpeedSettings(
                    ip: ip, port: 443, sni: "speed.cloudflare.com",
                    request: speedReq,
                    durationMs: cfg.speedTestSeconds * 1000,
                    maxBytes: cfg.speedTestBytes,
                    connectTimeoutMs: cfg.connectTimeoutMs))
                return (ip: ip, r: r)
            }
            if isCancelled() { return }
            for (ip, r) in speedRaw where r.ok {
                ipSpeed[ip] = r
            }
            let top = ipSpeed.sorted { $0.value.mbytesps > $1.value.mbytesps }.prefix(5)
            if top.isEmpty {
                await emit(.log("下载测速全部失败（speed.cloudflare.com 不可达或被限流），本次跳过速度列"))
            } else {
                for (ip, r) in top {
                    await emit(.log("速度 \(String(format: "%.2f", r.mbytesps)) MB/s（\(r.bytes/1024)KB） @ \(ip)"))
                }
            }
        }

        // ---------- 汇总 ----------
        let grouped = Dictionary(grouping: raw, by: { $0.ip })
        var rows: [ResultRow] = []
        for (ip, list) in grouped {
            let ok = list.filter { $0.o.isSuccess }
            guard !ok.isEmpty else { continue }
            let conns = ok.map { $0.o.connectMs }.filter { $0 >= 0 }
            let totals = ok.map { $0.o.totalMs }.filter { $0 >= 0 }
            let e2eColos = Set(ok.compactMap { $0.o.colo.isEmpty ? nil : $0.o.colo }).sorted()
            let minC = conns.min() ?? -1
            let avgC = conns.isEmpty ? -1 : conns.reduce(0, +) / conns.count
            let maxC = conns.max() ?? -1
            let avgT = totals.isEmpty ? -1 : totals.reduce(0, +) / totals.count
            // 区域以扫描阶段测到的机房为准；端到端 anycast 会汇聚到本地机房，不可靠。
            let scanColo = ipScanColo[ip] ?? ""
            let rc = isCF
                ? (ipRegion[ip] ?? locRegionMap[scanColo] ?? locRegionMap[e2eColos.first ?? ""] ?? "?")
                : cfg.edgeSource.rawValue
            // 展示机房：CF 优先显示扫描机房（真正代表该 IP 的地区）
            let colo = isCF
                ? (scanColo.isEmpty ? e2eColos.joined(separator: "/") : scanColo)
                : e2eColos.joined(separator: "/")
            rows.append(ResultRow(
                regionCode: rc,
                colo: colo,
                ip: ip,
                minConnectMs: minC,
                avgConnectMs: avgC,
                maxConnectMs: maxC,
                avgTotalMs: avgT,
                downloadMBps: ipSpeed[ip]?.mbytesps ?? 0,
                downloadBytes: ipSpeed[ip]?.bytes ?? 0,
                reach: ok.count,
                rounds: cfg.verifyRounds))
        }
        rows.sort { a, b in
            let ra = regionRank[a.regionCode] ?? 99
            let rb = regionRank[b.regionCode] ?? 99
            if ra != rb { return ra < rb }
            return a.avgConnectMs < b.avgConnectMs
        }

        await emit(.resultRows(rows))
        if rows.isEmpty {
            await emit(.failed("端到端全部失败。可能原因：目标域名未挂在 Cloudflare、CF 拦截、或端口不通。"))
            return
        }
        let best = rows.first!
        if best.downloadMBps > 0 {
            await emit(.log("最优节点：\(best.ip)（\(best.regionText)/\(best.colo)，连接 \(best.avgConnectMs)ms，\(String(format: "%.2f", best.downloadMBps)) MB/s）"))
        } else {
            await emit(.log("最优节点：\(best.ip)（\(best.regionText)/\(best.colo)，连接 \(best.avgConnectMs)ms）"))
        }
    }

    // MARK: - 扫描缓存

    static func saveScanCache(_ rows: [ScanRow], to url: URL) {
        guard let data = try? JSONEncoder().encode(rows) else { return }
        try? data.write(to: url, options: .atomic)
    }

    static func loadScanCache(_ url: URL) -> [ScanRow]? {
        guard let data = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode([ScanRow].self, from: data)
    }
}
