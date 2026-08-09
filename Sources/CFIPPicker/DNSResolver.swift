import Foundation

/// 通过 UDP:53 向公共递归解析器查询，解析域名 → CNAME 链 + 最终 A 记录。
/// 用于服务商智能识别（判断域名挂在哪家的边缘）。
enum DNSResolver {
    /// 按顺序尝试（国内网络优先用阿里/腾讯，避免被墙）
    static let resolvers = ["223.5.5.5", "119.29.29.29", "1.1.1.1", "8.8.8.8"]

    struct Chain {
        var cnameChain: [String] = []   // 各级 CNAME 目标（无 CNAME 则为空）
        var aRecords: [String] = []     // 最终 A 记录
    }

    /// 沿 CNAME 链向下收集，最多 5 跳；返回 CNAME 链与最终 A 记录
    static func resolveChain(_ host: String) async -> Chain {
        var chain = Chain()
        var current = host.trimmingCharacters(in: .whitespacesAndNewlines)
        for _ in 0..<5 {
            let records = await query(current)
            if let cname = records.first(where: { $0.type == 5 })?.data, !cname.isEmpty {
                chain.cnameChain.append(cname)
                current = cname
                continue
            }
            chain.aRecords = records.filter { $0.type == 1 }.map { $0.data }
            break
        }
        return chain
    }

    /// 向某个解析器查询一条 A 记录，返回应答里的 CNAME/A 记录
    static func query(_ host: String) async -> [DNSWire.DNSRecord] {
        let q = DNSWire.query(host, type: 1)
        for resolver in resolvers {
            let res = await DNSUDPProbe(ip: resolver, query: q).run()
            if res.error.isEmpty, !res.raw.isEmpty {
                return DNSWire.parseAnswerRecords(res.raw)
            }
        }
        return []
    }
}
