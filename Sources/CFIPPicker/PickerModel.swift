import Foundation
import AppKit
import Combine

enum RunState {
    case idle
    case running
    case done
    case failed
}

@MainActor
final class PickerModel: ObservableObject {
    // MARK: 配置
    @Published var domain = "cloudflare.com"
    @Published var portText = "443"
    @Published var selectedRegions: Set<String> = ["HK", "JP", "KR", "CA", "SG", "US"]
    @Published var topN = 5
    @Published var verifyRounds = 3
    @Published var scanThrottle = 64
    @Published var e2eThrottle = 4
    @Published var maxProbeText = "0"
    @Published var maxScanIPsText = "5000"   // 候选 IP 扫描上限（Google 等公开段巨大，防止全量扫太慢）
    @Published var samplesPer24 = 3          // 每个 /24 采样候选数（>1 能扫到末段不是 .1 的节点）
    @Published var scanIPv6 = false          // 同时扫 Cloudflare IPv6 段
    @Published var speedTestOn = true        // 端到端实测后下载测速（真实带宽）
    @Published var speedTestSecondsText = "4"
    @Published var rescan = false
    @Published var connectTimeoutText = "2000"
    @Published var readTimeoutText = "3000"
    @Published var edgeSource = EdgeSource.auto   // 域名优选用哪家的 IP 段

    // MARK: 运行状态
    @Published var state: RunState = .idle
    @Published var phaseText = "就绪"
    @Published var scanProgress = 0.0
    @Published var scanDetail = ""
    @Published var e2eProgress = 0.0
    @Published var e2eDetail = ""
    @Published var speedProgress = 0.0
    @Published var speedDetail = ""
    @Published var results: [ResultRow] = []
    @Published var logText = ""
    @Published var summaryText = ""

    private var cancelFlag: CancelFlag?

    // MARK: hosts 输出
    @Published var hostsText = ""          // 可写入 /etc/hosts 的配置块
    private var lastDomain = ""

    var isRunning: Bool { cancelFlag != nil }
    var hasResults: Bool { !results.isEmpty }

    // MARK: 控制

    func start() {
        guard cancelFlag == nil else { return }
        let domain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        lastDomain = domain
        guard !domain.isEmpty, !domain.contains("://") else {
            phaseText = "请输入目标域名（如 your.domain.com，不要带 http://）"
            return
        }
        guard let port = Int(portText), (1...65535).contains(port) else {
            phaseText = "端口无效"
            return
        }
        guard !selectedRegions.isEmpty else {
            phaseText = "请至少选择一个区域"
            return
        }

        let flag = CancelFlag()
        cancelFlag = flag
        state = .running
        phaseText = "准备中 ..."
        scanProgress = 0
        scanDetail = ""
        e2eProgress = 0
        e2eDetail = ""
        speedProgress = 0
        speedDetail = ""
        results = []
        summaryText = ""
        logText = ""
        appendLog("==> 目标 \(domain):\(port)  区域 \(selectedRegions.sorted().joined(separator: ","))  候选/轮数 \(max(1, topN))/\(max(1, verifyRounds))")

        Task {
            // 智能识别服务商（手动指定则跳过）
            var effectiveSource = edgeSource
            var det: EdgeDetection?
            if edgeSource == .auto {
                phaseText = "智能识别服务商 ..."
                appendLog("==> 智能识别 \(domain) 由哪家提供边缘服务 ...")
                det = await EdgeProviders.detect(domain)
                effectiveSource = det?.source ?? .unknown
                appendLog("==> \(det?.summary ?? "识别失败")")
                if let chain = det?.cnameChain, !chain.isEmpty {
                    appendLog("    CNAME 链：\(chain.joined(separator: " → "))")
                }
                if let ips = det?.aRecords, !ips.isEmpty {
                    appendLog("    解析 IP：\(ips.joined(separator: ", "))")
                }
                if !effectiveSource.hasPublicRanges, (det?.aRecords.isEmpty ?? true) {
                    phaseText = "域名解析失败，无法识别服务商"
                    appendLog("!! 域名解析失败，无法识别服务商")
                    state = .failed
                    cancelFlag = nil
                    return
                }
            }
            if flag.isCancelled {
                phaseText = "已停止"
                state = .idle
                cancelFlag = nil
                return
            }

            let resolvedIPs: [String] = effectiveSource.hasPublicRanges ? [] : (det?.aRecords ?? [])
            let cfg = PipelineConfig(
                domain: domain,
                port: port,
                edgeSource: effectiveSource,
                resolvedIPs: resolvedIPs,
                regions: allRegionCodes.filter { selectedRegions.contains($0) },
                topN: max(1, topN),
                verifyRounds: max(1, verifyRounds),
                scanThrottle: min(max(1, scanThrottle), 256),
                e2eThrottle: min(max(1, e2eThrottle), 16),
                maxProbe: Int(maxProbeText) ?? 0,
                maxScanIPs: max(1, Int(maxScanIPsText) ?? 5000),
                samplesPer24: max(1, samplesPer24),
                scanIPv6: scanIPv6,
                speedTestSeconds: speedTestOn ? max(1, Int(speedTestSecondsText) ?? 4) : 0,
                rescan: rescan,
                connectTimeoutMs: Int(connectTimeoutText) ?? 2000,
                readTimeoutMs: Int(readTimeoutText) ?? 3000,
                scanCacheURL: AppPaths.scanCacheURL
            )
            appendLog("==> IP 来源：\(effectiveSource.rawValue)")

            await Pipeline.run(cfg, isCancelled: { flag.isCancelled }) { [weak self] event in
                self?.handle(event)
            }
            if flag.isCancelled {
                phaseText = "已停止"
                state = .idle
            } else {
                state = .done
            }
            cancelFlag = nil
        }
    }

    func stop() {
        guard let flag = cancelFlag else { return }
        flag.cancel()
        phaseText = "正在停止 ..."
    }

    // MARK: 事件处理

    private func handle(_ event: PipelineEvent) {
        switch event {
        case .phase(let s):
            phaseText = s
        case .log(let s):
            appendLog(s)
        case .scanProgress(let scanned, let total, let reachable):
            scanProgress = total > 0 ? Double(scanned) / Double(total) : 0
            scanDetail = "\(scanned)/\(total)  可用 \(reachable)"
        case .e2eProgress(let done, let total):
            e2eProgress = total > 0 ? Double(done) / Double(total) : 0
            e2eDetail = "\(done)/\(total)"
        case .speedProgress(let done, let total):
            speedProgress = total > 0 ? Double(done) / Double(total) : 0
            speedDetail = "\(done)/\(total)"
        case .resultRows(let rows):
            results = rows
            summaryText = "共 \(rows.count) 个优化节点"
            if let best = rows.first {
                if best.downloadMBps > 0 {
                    summaryText = "最优：\(best.ip)（\(best.regionText)/\(best.colo)，连接 \(best.avgConnectMs)ms，\(String(format: "%.2f", best.downloadMBps)) MB/s）  共 \(rows.count) 个"
                } else {
                    summaryText = "最优：\(best.ip)（\(best.regionText)/\(best.colo)，连接 \(best.avgConnectMs)ms）  共 \(rows.count) 个"
                }
                if !lastDomain.isEmpty {
                    hostsText = "# \(lastDomain) 优选节点（CFIPPicker 生成）\n\(best.ip)\t\(lastDomain)\n"
                }
            }
            appendLog("==> 优化节点 \(rows.count) 个（按区域 + 连接延迟排序）")
            // 自动留一份结果副本
            saveResultsCSV(to: AppPaths.resultCSVURL)
        case .failed(let s):
            summaryText = s
            appendLog("!! \(s)")
        }
    }

    private func appendLog(_ s: String) {
        let line = s
        logText += line + "\n"
        if logText.count > 6000 {
            logText = String(logText.suffix(6000))
        }
    }

    // MARK: 导出

    func resultsCSV() -> String {
        var csv = "\u{FEFF}region,colo,ip,min_connect_ms,avg_connect_ms,max_connect_ms,avg_total_ms,download_mbps,download_bytes,reach,rounds\n"
        for r in results {
            csv += "\(r.regionText),\(r.colo),\(r.ip),\(r.minConnectMs),\(r.avgConnectMs),\(r.maxConnectMs),\(r.avgTotalMs),\(String(format: "%.3f", r.downloadMBps)),\(r.downloadBytes),\(r.reach),\(r.rounds)\n"
        }
        return csv
    }

    private func saveResultsCSV(to url: URL) {
        do {
            try resultsCSV().write(to: url, atomically: true, encoding: .utf8)
        } catch {
            // 非致命
        }
    }

    func exportCSV() {
        let panel = NSSavePanel()
        panel.title = "导出优化节点"
        panel.nameFieldStringValue = "cf_optimized.csv"
        panel.allowedContentTypes = [.commaSeparatedText]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            do {
                try self.resultsCSV().write(to: url, atomically: true, encoding: .utf8)
                self.appendLog("已导出 -> \(url.path)")
            } catch {
                self.appendLog("导出失败：\(error.localizedDescription)")
            }
        }
    }

    // MARK: hosts 配置

    /// 把当前 hosts 块存成文件（供手动粘贴或复制到 /etc/hosts）
    func exportHosts() {
        guard !hostsText.isEmpty else {
            phaseText = "还没有 hosts 内容，先运行优选或 GitHub 加速"
            return
        }
        let panel = NSSavePanel()
        panel.title = "导出 hosts 配置"
        panel.nameFieldStringValue = "cfp_hosts.txt"
        panel.allowedContentTypes = [.plainText]
        panel.begin { response in
            guard response == .OK, let url = panel.url else { return }
            do {
                try self.hostsText.write(to: url, atomically: true, encoding: .utf8)
                self.appendLog("已导出 hosts -> \(url.path)")
            } catch {
                self.appendLog("导出失败：\(error.localizedDescription)")
            }
        }
    }

    /// 写入 /etc/hosts：先备份、去掉本工具写入的旧行，再追加新块。会弹系统管理员授权。
    func applyHosts() {
        guard !hostsText.isEmpty else {
            phaseText = "还没有 hosts 内容，先运行优选或 GitHub 加速"
            return
        }
        do {
            let tmp = FileManager.default.temporaryDirectory
            let dataURL = tmp.appendingPathComponent("cfp_hosts_block.txt")
            let scriptURL = tmp.appendingPathComponent("cfp_apply_hosts.sh")
            try hostsText.write(to: dataURL, atomically: true, encoding: .utf8)
            // 从新块提取域名，去掉旧条目避免重复
            let domains = hostsText.split(whereSeparator: \.isNewline)
                .filter { !$0.hasPrefix("#") && !$0.isEmpty }
                .compactMap { $0.split(whereSeparator: \.isWhitespace).last }
            let grepPat = domains.joined(separator: "\\|")
            var sh = "#!/bin/bash\nset -e\nH=/etc/hosts\n"
            sh += "cp \"$H\" \"$H.cfp.bak\" 2>/dev/null || true\n"
            sh += "if [ -n \"\(grepPat)\" ]; then grep -vE \"\(grepPat)\" \"$H\" > \"$H.cfp.tmp\"; else cp \"$H\" \"$H.cfp.tmp\"; fi\n"
            sh += "cat '\(dataURL.path)' >> \"$H.cfp.tmp\"\n"
            sh += "mv \"$H.cfp.tmp\" \"$H\"\n"
            try sh.write(to: scriptURL, atomically: true, encoding: .utf8)

            let p = Process()
            p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
            p.arguments = ["-e", "do shell script \"bash '\(scriptURL.path)'\" with administrator privileges"]
            appendLog("正在写入 /etc/hosts（会弹出管理员授权）...")
            Task.detached { [weak self] in
                try? p.run()
                p.waitUntilExit()
                let ok = p.terminationStatus == 0
                let owner = self
                await MainActor.run {
                    owner?.appendLog(ok ? "已写入 /etc/hosts（原文件备份为 /etc/hosts.cfp.bak）" : "写入失败（可能取消了授权，或用“导出 hosts”手动处理）")
                }
            }
        } catch {
            appendLog("写入 hosts 失败：\(error.localizedDescription)")
        }
    }

    /// GitHub 一键加速：批量解析常用 GitHub 域名并直连实测，生成 hosts 配置块
    func runGitHub() {
        guard cancelFlag == nil else { return }
        let flag = CancelFlag()
        cancelFlag = flag
        state = .running
        phaseText = "GitHub 加速扫描 ..."
        scanProgress = 0
        scanDetail = ""
        e2eProgress = 0
        e2eDetail = ""
        speedProgress = 0
        speedDetail = ""
        results = []
        summaryText = ""
        hostsText = ""
        logText = ""
        appendLog("==> GitHub 一键加速：解析并实测 \(GitHubPreset.domains.count) 个常用域名")

        Task { [weak self] in
            guard let self else { return }
            let result = await GitHubRunner.run(
                domains: GitHubPreset.domains,
                connectTimeoutMs: Int(self.connectTimeoutText) ?? 3000,
                readTimeoutMs: Int(self.readTimeoutText) ?? 4000,
                maxConcurrency: 12,
                isCancelled: { flag.isCancelled },
                onProgress: { done, total in
                    Task { @MainActor in
                        self.scanProgress = total > 0 ? Double(done) / Double(total) : 0
                        self.scanDetail = "\(done)/\(total)"
                        self.phaseText = "GitHub 加速扫描 \(done)/\(total)"
                    }
                })
            if flag.isCancelled {
                self.phaseText = "已停止"
                self.state = .idle
                self.cancelFlag = nil
                return
            }
            var block = "# GitHub 加速 hosts（CFIPPicker 生成，共 \(result.rows.count) 个可用域名）\n"
            for r in result.rows.sorted(by: { $0.connectMs < $1.connectMs }) {
                block += "\(r.ip)\t\(r.domain)\t# \(r.connectMs)ms HTTP\(r.status)\n"
            }
            self.hostsText = block
            for r in result.rows.sorted(by: { $0.domain < $1.domain }) {
                self.appendLog("\(r.domain) -> \(r.ip)  \(r.connectMs)ms  HTTP\(r.status)")
            }
            if result.failedDomains.isEmpty {
                self.summaryText = "全部 \(result.rows.count) 个 GitHub 域名已优选，点“写入 hosts”生效"
            } else {
                self.summaryText = "\(result.rows.count) 个可用，失败 \(result.failedDomains.count) 个：\(result.failedDomains.joined(separator: ", "))"
                self.appendLog("!! 无法解析/被墙：\(result.failedDomains.joined(separator: ", "))")
            }
            self.state = .done
            self.cancelFlag = nil
        }
    }
}

// MARK: - 路径

enum AppPaths {
    static var supportDir: URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = base.appendingPathComponent("CFIPPicker", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    static var scanCacheURL: URL {
        supportDir.appendingPathComponent("cf_results.json")
    }

    static var resultCSVURL: URL {
        supportDir.appendingPathComponent("cf_optimized.csv")
    }
}
