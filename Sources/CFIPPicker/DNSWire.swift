import Foundation

/// DNS 报文的构造与解析（用于 DoH / UDP53 实测，以及服务商智能识别的 CNAME 链/解析）。
enum DNSWire {
    /// 一条解析出的 DNS 记录（只关心 CNAME 与 A）
    struct DNSRecord {
        let name: String
        let type: UInt16      // 1=A, 5=CNAME
        let data: String      // A: IP；CNAME: 目标域名
    }

    /// 构造一条查询报文（QTYPE 默认 A=1，CNAME=5）
    static func query(_ hostname: String, type: UInt16 = 1, id: UInt16 = 0x1234) -> Data {
        var d = Data()
        func u16(_ v: UInt16) {
            d.append(UInt8((v >> 8) & 0xff))
            d.append(UInt8(v & 0xff))
        }
        u16(id)            // 事务 ID
        u16(0x0100)        // 标准查询，RD=1
        u16(1)             // QDCOUNT
        u16(0); u16(0); u16(0)
        for part in hostname.split(separator: ".") {
            let p = Data(part.utf8)
            d.append(UInt8(min(p.count, 63)))
            d.append(p)
        }
        d.append(0)        // 根标签
        u16(type)          // QTYPE
        u16(1)             // QCLASS = IN
        return d
    }

    /// 响应头 ANCOUNT（答案条数）
    static func answerCount(_ resp: Data) -> Int {
        guard resp.count >= 12 else { return 0 }
        return (Int(resp[6]) << 8) | Int(resp[7])
    }

    /// 响应 RCODE（0=无错误，3=NXDOMAIN）
    static func rcode(_ resp: Data) -> Int {
        guard resp.count >= 4 else { return -1 }
        return Int(resp[3]) & 0x0f
    }

    /// 解析应答里的 CNAME / A 记录（支持名称压缩指针）
    static func parseAnswerRecords(_ resp: Data) -> [DNSRecord] {
        guard resp.count >= 12, rcode(resp) == 0 else { return [] }
        let qd = (Int(resp[4]) << 8) | Int(resp[5])
        let an = (Int(resp[6]) << 8) | Int(resp[7])
        var pos = 12
        // 跳过 question 段
        for _ in 0..<qd {
            guard let (np, _) = readName(resp, from: pos) else { return [] }
            pos = np + 4
        }
        var out: [DNSRecord] = []
        for _ in 0..<an {
            guard let (np, name) = readName(resp, from: pos) else { break }
            var p = np
            guard p + 10 <= resp.count else { break }
            let type = (UInt16(resp[p]) << 8) | UInt16(resp[p + 1])
            let rdlen = (Int(resp[p + 8]) << 8) | Int(resp[p + 9])
            let dataStart = p + 10
            guard dataStart + rdlen <= resp.count else { break }
            var data = ""
            if type == 1, rdlen == 4 {
                data = "\(resp[dataStart]).\(resp[dataStart + 1]).\(resp[dataStart + 2]).\(resp[dataStart + 3])"
            } else if type == 5 {
                if let (_, target) = readName(resp, from: dataStart) {
                    data = target
                }
            }
            out.append(DNSRecord(name: name, type: type, data: data))
            p = dataStart + rdlen
            pos = p
        }
        return out
    }

    /// 解码一段域名（支持压缩指针），返回 (下一字段偏移, 完整域名)
    private static func readName(_ resp: Data, from start: Int) -> (Int, String)? {
        var labels: [String] = []
        var pos = start
        var end = start
        var jumped = false
        var steps = 0
        while steps < 64 {
            steps += 1
            guard pos < resp.count else { return nil }
            let len = Int(resp[pos])
            if len == 0 {
                pos += 1
                if !jumped { end = pos }
                break
            } else if len & 0xC0 == 0xC0 {
                guard pos + 1 < resp.count else { return nil }
                let off = ((len & 0x3F) << 8) | Int(resp[pos + 1])
                if !jumped { end = pos + 2 }
                jumped = true
                pos = off
            } else if len & 0xC0 == 0 {
                guard pos + 1 + len <= resp.count else { return nil }
                let label = String(decoding: resp.subdata(in: (pos + 1)..<(pos + 1 + len)), as: UTF8.self)
                labels.append(label)
                pos += 1 + len
            } else {
                return nil
            }
        }
        return (end, labels.joined(separator: "."))
    }

    /// RFC 8484 DoH GET 的 base64url 编码
    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    /// DoH GET 请求报文
    static func dohGET(host: String, query: Data) -> Data {
        let b64 = base64URL(query)
        var s = "GET /dns-query?dns=\(b64) HTTP/1.1\r\n"
        s += "Host: \(host)\r\n"
        s += "Accept: application/dns-message\r\n"
        s += "Connection: close\r\n"
        s += "User-Agent: Mozilla/5.0\r\n\r\n"
        return Data(s.utf8)
    }
}
