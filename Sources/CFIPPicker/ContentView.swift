import SwiftUI
import AppKit

struct ContentView: View {
    @StateObject private var model = PickerModel()
    @State private var selectedRow: ResultRow.ID?

    /// 手动指定 IP 来源时可选的服务商（其余为自动识别结果）
    static let edgeOptions: [EdgeSource] = [.auto, .cloudflare, .fastly, .google]

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            settingsSection
            Divider()
            progressSection
            Divider()
            resultsSection
            if !model.hostsText.isEmpty {
                Divider()
                hostsSection
            }
        }
        .padding(16)
        .frame(minWidth: 940, minHeight: 680)
    }

    // MARK: - 配置区

    private var settingsSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Image(systemName: "bolt.horizontal.circle.fill")
                    .foregroundStyle(.orange)
                Text("CF 优选节点").font(.title2.bold())
                Text("智能识别域名挂在哪家边缘，挑最快节点，一键写入 hosts").foregroundStyle(.secondary)
                Spacer()
            }

            HStack(spacing: 8) {
                Text("目标域名").foregroundStyle(.secondary)
                TextField("your.domain.com", text: $model.domain)
                    .textFieldStyle(.roundedBorder)
                    .frame(minWidth: 220)
                Text("端口").foregroundStyle(.secondary)
                TextField("443", text: $model.portText)
                    .textFieldStyle(.roundedBorder)
                    .frame(width: 60)
                Spacer()
                Toggle("重新扫描", isOn: $model.rescan)
                    .toggleStyle(.checkbox)
                    .help("勾选后强制重新扫描全量 IP；否则复用上次扫描缓存，秒级出结果")
            }

            HStack(spacing: 8) {
                Text("区域").foregroundStyle(.secondary)
                ForEach(allRegionCodes, id: \.self) { rc in
                    Toggle(regionLabel[rc] ?? rc, isOn: Binding(
                        get: { model.selectedRegions.contains(rc) },
                        set: { on in
                            if on { model.selectedRegions.insert(rc) } else { model.selectedRegions.remove(rc) }
                        }
                    ))
                    .toggleStyle(.checkbox)
                }
                Spacer()
            }

            HStack(spacing: 8) {
                Text("IP 来源").foregroundStyle(.secondary)
                Picker("IP 来源", selection: $model.edgeSource) {
                    ForEach(Self.edgeOptions) { s in
                        Text(s.rawValue).tag(s)
                    }
                }
                .pickerStyle(.menu)
                .frame(width: 160)
                Text("自动识别域名挂在哪家边缘，改用对应 IP 段优选（CF 才支持按区域）").font(.caption).foregroundStyle(.tertiary)
                Spacer()
            }

            HStack(spacing: 10) {
                numberField("每区候选数", value: $model.topN)
                numberField("验证轮数", value: $model.verifyRounds)
                numberField("扫描并发", value: $model.scanThrottle)
                numberField("实测并发", value: $model.e2eThrottle)
                VStack(alignment: .trailing, spacing: 0) {
                    Text("候选上限").font(.caption2).foregroundStyle(.secondary)
                    TextField("5000", text: $model.maxScanIPsText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 70)
                        .help("IP 段巨大的服务商（如 Google 约 8 万候选）只扫前 N 个，防太慢")
                }
                VStack(alignment: .trailing, spacing: 0) {
                    Text("快速测试").font(.caption2).foregroundStyle(.secondary)
                    TextField("0=全部", text: $model.maxProbeText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 70)
                }
                Spacer()
            }

            HStack(spacing: 10) {
                Toggle("IPv6 扫描", isOn: $model.scanIPv6)
                    .toggleStyle(.checkbox)
                    .help("同时扫描 Cloudflare IPv6 段（需本机有 IPv6 连通性）")
                numberField("每段采样数", value: $model.samplesPer24)
                    .help("每个 /24 采样多个 IP，不再只扫 .1（借鉴 CloudflareSpeedTest）；越大覆盖越广但越慢")
                Toggle("下载测速", isOn: $model.speedTestOn)
                    .toggleStyle(.checkbox)
                    .help("端到端实测后从 speed.cloudflare.com 下载测真实带宽（借鉴 CloudflareSpeedTest）")
                VStack(alignment: .trailing, spacing: 0) {
                    Text("测速秒数").font(.caption2).foregroundStyle(.secondary)
                    TextField("4", text: $model.speedTestSecondsText)
                        .textFieldStyle(.roundedBorder)
                        .frame(width: 50)
                        .help("每个候选下载测速的窗口秒数")
                }
                Spacer()
            }

            HStack(spacing: 10) {
                Button(action: { model.start() }) {
                    Label("开始优选", systemImage: "play.fill")
                }
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                .disabled(model.isRunning)

                Button(action: { model.stop() }) {
                    Label("停止", systemImage: "stop.fill")
                }
                .controlSize(.large)
                .disabled(!model.isRunning)

                Button(action: { model.exportCSV() }) {
                    Label("导出 CSV", systemImage: "square.and.arrow.up")
                }
                .controlSize(.large)
                .disabled(!model.hasResults)

                Button(action: { model.runGitHub() }) {
                    Label("GitHub 一键加速", systemImage: "network")
                }
                .controlSize(.large)
                .disabled(model.isRunning)
                .help("批量解析并实测常用 GitHub 域名，生成可写入 hosts 的最优 IP")

                Spacer()

                if model.state == .running {
                    ProgressView().controlSize(.small)
                }
                Text(model.phaseText).foregroundStyle(.secondary).lineLimit(1)
            }
        }
    }

    private func numberField(_ label: String, value: Binding<Int>) -> some View {
        VStack(alignment: .trailing, spacing: 0) {
            Text(label).font(.caption2).foregroundStyle(.secondary)
            TextField(label, value: value, format: .number)
                .textFieldStyle(.roundedBorder)
                .frame(width: 58)
                .multilineTextAlignment(.trailing)
        }
    }

    // MARK: - 进度区

    private var progressSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            if !model.scanDetail.isEmpty {
                HStack(spacing: 8) {
                    Text("扫描").frame(width: 44, alignment: .trailing).foregroundStyle(.secondary)
                    ProgressView(value: model.scanProgress).frame(maxWidth: .infinity)
                    Text(model.scanDetail).monospacedDigit().font(.callout).frame(width: 170, alignment: .trailing)
                }
            }
            if !model.e2eDetail.isEmpty {
                HStack(spacing: 8) {
                    Text("实测").frame(width: 44, alignment: .trailing).foregroundStyle(.secondary)
                    ProgressView(value: model.e2eProgress).frame(maxWidth: .infinity)
                    Text("\(model.e2eDetail) 次").monospacedDigit().font(.callout).frame(width: 170, alignment: .trailing)
                }
            }
            if !model.speedDetail.isEmpty {
                HStack(spacing: 8) {
                    Text("测速").frame(width: 44, alignment: .trailing).foregroundStyle(.secondary)
                    ProgressView(value: model.speedProgress).frame(maxWidth: .infinity)
                    Text(model.speedDetail).monospacedDigit().font(.callout).frame(width: 170, alignment: .trailing)
                }
            }
            ScrollView {
                Text(model.logText)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(height: 84)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(Color.primary.opacity(0.04))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .strokeBorder(Color.primary.opacity(0.08))
            )
        }
    }

    // MARK: - hosts 配置区

    private var hostsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text("hosts 配置").font(.headline)
                Text("把选出的 IP 固定到 /etc/hosts，绕过 DNS 直达最优节点").foregroundStyle(.secondary)
                Spacer()
                Button(action: { model.exportHosts() }) {
                    Label("导出 hosts", systemImage: "square.and.arrow.up")
                }
                .controlSize(.small)
                Button(action: { model.applyHosts() }) {
                    Label("写入 /etc/hosts", systemImage: "pencil.circle")
                }
                .controlSize(.small)
                .help("先备份 /etc/hosts，去掉旧条目后追加；会弹系统管理员授权")
            }
            ScrollView {
                Text(model.hostsText)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .textSelection(.enabled)
            }
            .frame(height: 96)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(Color.primary.opacity(0.04))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6)
                    .strokeBorder(Color.primary.opacity(0.08))
            )
        }
    }

    // MARK: - 结果区

    private var resultsSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text("优化结果").font(.headline)
                if !model.summaryText.isEmpty {
                    Text(model.summaryText).foregroundStyle(.secondary).lineLimit(1).truncationMode(.middle)
                }
                Spacer()
            }
            if model.results.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "magnifyingglass")
                        .font(.system(size: 30))
                        .foregroundStyle(.tertiary)
                    Text("填入目标域名，点击“开始优选”。")
                        .foregroundStyle(.secondary)
                    Text("智能识别域名所属边缘服务商 → 拉对应 IP 段扫描 → 选延迟最低候选 → 端到端实测。GitHub 卡可用“GitHub 一键加速”批量生成 hosts。")
                        .font(.caption)
                        .foregroundStyle(.tertiary)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Table(model.results, selection: $selectedRow) {
                    TableColumn("区域") { r in Text(r.regionText) }.width(48)
                    TableColumn("colo") { r in Text(r.colo).monospaced() }.width(70)
                    TableColumn("IP") { r in Text(r.ip).monospaced() }
                    TableColumn("连接ms") { r in Text("\(r.avgConnectMs)").monospacedDigit() }.width(72)
                    TableColumn("min/max") { r in Text("\(r.minConnectMs)/\(r.maxConnectMs)").monospacedDigit() }.width(90)
                    TableColumn("总ms") { r in Text("\(r.avgTotalMs)").monospacedDigit() }.width(64)
                    TableColumn("速度MB/s") { r in Text(r.downloadMBps > 0 ? String(format: "%.2f", r.downloadMBps) : "-").monospacedDigit() }.width(86)
                    TableColumn("轮次") { r in Text("\(r.reach)/\(r.rounds)").monospacedDigit() }.width(52)
                }
                .contextMenu(forSelectionType: ResultRow.self) { rows in
                    if let r = rows.first {
                        Button("复制 IP") { copyText(r.ip) }
                        Button("复制整行") { copyText(rowText(r)) }
                        Button("复制该行 hosts 片段") { copyText("\(r.ip)\tYOUR_DOMAIN   # \(r.regionText)(\(r.colo)) \(r.avgConnectMs)ms") }
                        Divider()
                    }
                    Button("复制全部 IP") { copyText(model.results.map(\.ip).joined(separator: "\n")) }
                    Button("复制全部结果") { copyText(model.results.map(rowText).joined(separator: "\n")) }
                }
            }
        }
    }

    // MARK: - 复制

    private func copyText(_ s: String) {
        let p = NSPasteboard.general
        p.clearContents()
        p.setString(s, forType: .string)
    }

    private func rowText(_ r: ResultRow) -> String {
        let speed = r.downloadMBps > 0 ? String(format: "%.2fMB/s", r.downloadMBps) : "-"
        return "\(r.regionText)  \(r.colo)  \(r.ip)  \(r.avgConnectMs)ms  min/max \(r.minConnectMs)/\(r.maxConnectMs)  总 \(r.avgTotalMs)ms  速度 \(speed)  reach \(r.reach)/\(r.rounds)"
    }
}
