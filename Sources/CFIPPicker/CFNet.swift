import Foundation

enum CFError: LocalizedError {
    case http(Int)
    case badJSON

    var errorDescription: String? {
        switch self {
        case .http(let code): return "拉取 IP 列表失败 (HTTP \(code))"
        case .badJSON: return "IP 列表返回格式异常"
        }
    }
}

enum CFNet {
    /// 从 Cloudflare 官方接口拉取全部 IPv4 CIDR 段
    static func fetchIPv4CIDRs() async throws -> [String] {
        try await fetchCloudflareCIDRs().v4
    }

    /// 从 Cloudflare 官方接口拉取全部 IPv6 CIDR 段
    static func fetchIPv6CIDRs() async throws -> [String] {
        try await fetchCloudflareCIDRs().v6
    }

    /// 从 Cloudflare 官方接口一次性拉取 IPv4 + IPv6 CIDR 段
    static func fetchCloudflareCIDRs() async throws -> (v4: [String], v6: [String]) {
        let url = URL(string: "https://api.cloudflare.com/client/v4/ips")!
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw CFError.http(http.statusCode)
        }
        let json = try JSONSerialization.jsonObject(with: data) as? [String: Any]
        let result = json?["result"] as? [String: Any]
        guard let v4 = result?["ipv4_cidrs"] as? [String],
              let v6 = result?["ipv6_cidrs"] as? [String] else { throw CFError.badJSON }
        return (v4, v6)
    }

    // MARK: - IPv4 候选展开（确定性多样本采样）

    /// 把 CIDR 段展开成候选 IPv4。
    /// 借鉴 CloudflareSpeedTest：不再只取每个 /24 的 `.1`，而是在末段 1...254
    /// 内确定性随机采样 `samplesPer24` 个（同一 /24 每次展开结果一致，利于扫描缓存复用）。
    static func expandCIDRs(_ cidrs: [String], samplesPer24: Int = 1) -> [String] {
        let s = max(1, samplesPer24)
        var ips: [String] = []
        ips.reserveCapacity(cidrs.count * s * 2)
        for cidr in cidrs {
            guard let slash = cidr.firstIndex(of: "/") else { continue }
            let prefixText = String(cidr[slash...].dropFirst())
            guard let prefix = Int(prefixText),
                  let base = ipv4ToUInt32(String(cidr[..<slash])) else { continue }
            if prefix >= 24 {
                appendV4Samples(&ips, base: base, count: s)
            } else {
                let blocks = 1 << (24 - prefix)
                for i in 0..<blocks {
                    appendV4Samples(&ips, base: base &+ UInt32(i * 256), count: s)
                }
            }
        }
        return ips
    }

    private static func appendV4Samples(_ ips: inout [String], base: UInt32, count: Int) {
        if count <= 1 {
            var cand = base &+ 1
            if (cand & 0xFF) == 0 || (cand & 0xFF) == 255 { cand = base &+ 1 }
            ips.append(uint32ToIPv4(cand))
            return
        }
        let seed = base &* 0x9E3779B1 &+ 0x85EBCA6B
        var used = Set<UInt32>()
        var idx: UInt32 = 0
        var taken = 0
        while taken < count, used.count < 254 {
            var off = seed &+ idx &* 0x6D2B79F5
            off = (off ^ (off >> 15)) &* 0x2C1B3C6D
            off = (off ^ (off >> 13)) &* 0x297A2D39
            off ^= off >> 16
            idx += 1
            let octet = ((off & 0xFF) % 254) + 1   // 1...254，跳过网络号与广播地址
            guard !used.contains(octet) else { continue }
            used.insert(octet)
            ips.append(uint32ToIPv4(base &+ octet))
            taken += 1
        }
    }

    // MARK: - IPv6 候选展开（确定性多样本采样）

    /// 在 IPv6 段内确定性随机采样（随机化网络前缀之后的位），每段采样 `samplesPer` 个。
    static func expandIPv6CIDRs(_ cidrs: [String], samplesPer: Int = 8) -> [String] {
        let n = max(1, samplesPer)
        var out: [String] = []
        var seen = Set<String>()
        for cidr in cidrs {
            guard let slash = cidr.firstIndex(of: "/") else { continue }
            let prefixText = String(cidr[slash...].dropFirst())
            guard let prefix = Int(prefixText),
                  let base = parseIPv6(String(cidr[..<slash])) else { continue }
            let hostBits = 128 - prefix
            if hostBits <= 0 {
                let s = ipv6ToString(base)
                if seen.insert(s).inserted { out.append(s) }
                continue
            }
            // 种子由段基地址决定，保证同段每次展开结果一致
            var seed: UInt64 = UInt64(prefix)
            for h in base { seed = seed &* 0x9E3779B97F4A7C15 ^ UInt64(h) }
            let maxHosts = hostBits >= 32 ? n : min(n, 1 << hostBits)
            var taken = 0
            var attempt: UInt64 = 0
            while taken < maxHosts, attempt < UInt64(n) * 8 + 16 {
                attempt += 1
                let g = randomizeIPv6(base, prefix: prefix, seed: seed &+ attempt)
                let s = ipv6ToString(g)
                if seen.insert(s).inserted {
                    out.append(s)
                    taken += 1
                }
            }
        }
        return out
    }

    private static func randomizeIPv6(_ base: [UInt16], prefix: Int, seed: UInt64) -> [UInt16] {
        var g = base
        var r = random64(seed)
        let hostBits = 128 - prefix
        if hostBits >= 64 {
            for k in 4..<8 {
                r = random64(r)
                g[k] = UInt16(truncatingIfNeeded: r >> 48)
            }
        } else if hostBits >= 16 {
            r = random64(r)
            g[7] = UInt16(truncatingIfNeeded: r >> 48)
        } else if hostBits >= 8 {
            r = random64(r)
            g[7] = UInt16((g[7] & 0xFF00) | UInt16(truncatingIfNeeded: r >> 56))
        }
        return g
    }

    private static func random64(_ x: UInt64) -> UInt64 {
        var z = x &+ 0x9E3779B97F4A7C15
        z = (z ^ (z >> 30)) &* 0xBF58476D1CE4E5B9
        z = (z ^ (z >> 27)) &* 0x94D049BB133111EB
        return z ^ (z >> 31)
    }

    /// 解析 IPv6 字符串为 8 组 UInt16（支持 :: 压缩与完整 8 组写法）
    static func parseIPv6(_ s: String) -> [UInt16]? {
        let hasDoubleColon = s.contains("::")
        var head: [String] = []
        var tail: [String] = []
        if let double = s.range(of: "::") {
            let left = String(s[s.startIndex..<double.lowerBound])
            let right = String(s[double.upperBound..<s.endIndex])
            if left.contains("::") || right.contains("::") { return nil }
            head = left.isEmpty ? [] : left.split(separator: ":").map(String.init)
            tail = right.isEmpty ? [] : right.split(separator: ":").map(String.init)
        } else {
            head = s.split(separator: ":").map(String.init)
        }
        let total = head.count + tail.count
        guard total <= 8 else { return nil }
        // 无 :: 压缩时必须恰好 8 组；有 :: 时用 0 补齐
        if !hasDoubleColon && total != 8 { return nil }
        var groups = head.compactMap { UInt16($0, radix: 16) }
        guard groups.count == head.count else { return nil }
        groups.append(contentsOf: repeatElement(0, count: 8 - total))
        let t = tail.compactMap { UInt16($0, radix: 16) }
        guard t.count == tail.count else { return nil }
        groups.append(contentsOf: t)
        return groups.count == 8 ? groups : nil
    }

    static func ipv6ToString(_ groups: [UInt16]) -> String {
        groups.map { String($0, radix: 16) }.joined(separator: ":")
    }

    // MARK: - 其他服务商段

    /// 从 Fastly 官方接口拉取全部 IPv4 CIDR 段
    static func fetchFastlyCIDRs() async throws -> [String] {
        let url = URL(string: "https://api.fastly.com/public-ip-list")!
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw CFError.http(http.statusCode)
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let addresses = json["addresses"] as? [String] else { throw CFError.badJSON }
        return addresses.filter { $0.contains(".") && !$0.contains(":") }
    }

    /// 从 Google 官方接口拉取全部 IPv4 CIDR 段（goog.json 含 Google 全线网络）
    static func fetchGoogleCIDRs() async throws -> [String] {
        let url = URL(string: "https://www.gstatic.com/ipranges/goog.json")!
        var request = URLRequest(url: url)
        request.timeoutInterval = 30
        let (data, response) = try await URLSession.shared.data(for: request)
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw CFError.http(http.statusCode)
        }
        guard let json = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              let prefixes = json["prefixes"] as? [[String: Any]] else { throw CFError.badJSON }
        return prefixes.compactMap { $0["ipv4Prefix"] as? String }
    }

    /// 判断某个 IPv4 是否落在任一 CIDR 段内（服务商智能识别用）
    static func ipv4(_ ip: String, inCIDRs cidrs: [String]) -> Bool {
        guard let target = ipv4ToUInt32(ip) else { return false }
        for cidr in cidrs {
            guard let slash = cidr.firstIndex(of: "/") else { continue }
            guard let prefix = Int(cidr[slash...].dropFirst()),
                  let base = ipv4ToUInt32(String(cidr[..<slash])) else { continue }
            let hostBits = 32 - min(prefix, 32)
            let range = hostBits >= 32 ? UInt32.max : ((UInt32(1) << hostBits) &- 1)
            if target >= base, target <= base &+ range { return true }
        }
        return false
    }

    static func ipv4ToUInt32(_ ip: String) -> UInt32? {
        let parts = ip.split(separator: ".").compactMap { UInt8($0) }
        guard parts.count == 4 else { return nil }
        return (UInt32(parts[0]) << 24) | (UInt32(parts[1]) << 16) | (UInt32(parts[2]) << 8) | UInt32(parts[3])
    }

    static func uint32ToIPv4(_ u: UInt32) -> String {
        "\((u >> 24) & 0xFF).\((u >> 16) & 0xFF).\((u >> 8) & 0xFF).\(u & 0xFF)"
    }
}
