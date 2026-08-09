import SwiftUI
import AppKit

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        let args = CommandLine.arguments
        // 命令行自检：swift run CFIPPicker --selftest
        if args.contains("--selftest") {
            runSelfTest()
            return
        }
        // 命令行完整流水线：swift run CFIPPicker --cli <域名> [maxProbe]
        if let cliIdx = args.firstIndex(of: "--cli") {
            runCLI(Array(args[(cliIdx + 1)...]))
            return
        }
        // 命令行 GitHub 一键加速：swift run CFIPPicker --github
        if args.contains("--github") {
            runGitHubCLI()
            return
        }
        // 用 `swift run` 以裸可执行文件启动时，保证窗口能拿到焦点并显示在 Dock
        NSApp.activate(ignoringOtherApps: true)
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        true
    }

    private func runSelfTest() {
        let request = Data("GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\nConnection: close\r\nUser-Agent: Mozilla/5.0\r\n\r\n".utf8)
        let ips = ["1.1.1.1", "104.16.0.1", "172.64.0.1", "8.8.8.8"]
        print("== selftest: 直连 CF IP 探测 (SNI=www.cloudflare.com)")
        Task {
            for ip in ips {
                let o = await ProbeRunner.run(ProbeSettings(
                    ip: ip, port: 443, sni: "www.cloudflare.com",
                    request: request,
                    connectTimeoutMs: 3000, readTimeoutMs: 3000, stopAtHeaders: false))
                print(String(format: "%@: status=%d connect=%dms total=%dms colo=%@ loc=%@ err=%@",
                             ip, o.statusCode, o.connectMs, o.totalMs, o.colo, o.loc, o.error))
            }
            exit(0)
        }
    }

    /// 命令行完整流水线：swift run CFIPPicker --cli <域名> [maxProbe]
    private func runCLI(_ args: [String]) {
        let domain = args.first ?? "cloudflare.com"
        let maxProbe = args.count > 1 ? (Int(args[1]) ?? 200) : 200
        let flag = CancelFlag()
        print("== cli 流水线: 目标 \(domain), maxProbe \(maxProbe)")
        Task {
            // 智能识别服务商
            let det = await EdgeProviders.detect(domain)
            print("## 智能识别: \(det.summary)")
            if !det.source.hasPublicRanges, det.aRecords.isEmpty {
                print("!! 域名解析失败")
                exit(1)
            }
            let cfg = PipelineConfig(
                domain: domain, port: 443,
                edgeSource: det.source,
                resolvedIPs: det.source.hasPublicRanges ? [] : det.aRecords,
                regions: allRegionCodes, topN: 5, verifyRounds: 3,
                scanThrottle: 64, e2eThrottle: 4,
                maxProbe: maxProbe, maxScanIPs: 8000, samplesPer24: 3,
                scanIPv6: CommandLine.arguments.contains("--v6"),
                speedTestSeconds: CommandLine.arguments.contains("--nospeed") ? 0 : 4,
                rescan: CommandLine.arguments.contains("--rescan"),
                connectTimeoutMs: 2000, readTimeoutMs: 3000,
                scanCacheURL: AppPaths.scanCacheURL)
            print("## IP 来源: \(det.source.rawValue)")
            await Pipeline.run(cfg, isCancelled: { flag.isCancelled }) { event in
                switch event {
                case .phase(let s): print("## \(s)")
                case .log(let s): print(s)
                case .scanProgress(let scanned, let total, let reachable):
                    print(String(format: "[扫描] %d/%d 可用 %d", scanned, total, reachable))
                case .e2eProgress(let done, let total):
                    print(String(format: "[实测] %d/%d", done, total))
                case .speedProgress(let done, let total):
                    print(String(format: "[测速] %d/%d", done, total))
                case .resultRows(let rows):
                    for r in rows {
                        let speed = r.downloadMBps > 0 ? String(format: " %.2fMB/s", r.downloadMBps) : ""
                        print(String(format: "RESULT %@ %@ %@ avg=%dms min/max=%d/%d total=%dms%@ reach=%d/%d",
                                     r.regionText, r.colo, r.ip, r.avgConnectMs, r.minConnectMs,
                                     r.maxConnectMs, r.avgTotalMs, speed, r.reach, r.rounds))
                    }
                case .failed(let s):
                    print("!! \(s)")
                }
            }
            exit(0)
        }
    }

    /// 命令行 GitHub 一键加速：swift run CFIPPicker --github
    private func runGitHubCLI() {
        let flag = CancelFlag()
        print("== github 一键加速: \(GitHubPreset.domains.count) 个常用域名")
        Task {
            let result = await GitHubRunner.run(
                domains: GitHubPreset.domains,
                connectTimeoutMs: 3000, readTimeoutMs: 4000, maxConcurrency: 12,
                isCancelled: { flag.isCancelled },
                onProgress: { done, total in
                    print(String(format: "[扫描] %d/%d", done, total))
                })
            for r in result.rows.sorted(by: { $0.connectMs < $1.connectMs }) {
                print(String(format: "HOSTS %@\t%@\t# %dms HTTP%d", r.domain, r.ip, r.connectMs, r.status))
            }
            if !result.failedDomains.isEmpty {
                print("!! 失败：\(result.failedDomains.joined(separator: ", "))")
            }
            print("== 共 \(result.rows.count) 个可用域名，追加到 /etc/hosts 即可生效")
            exit(0)
        }
    }
}

@main
struct CFIPPickerApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var appDelegate

    var body: some Scene {
        WindowGroup("CF 优选节点") {
            ContentView()
        }
        .windowResizability(.contentMinSize)
    }
}
