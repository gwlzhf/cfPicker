import Foundation

// 机房(colo)代码 -> 区域
let locRegionMap: [String: String] = [
    // 日本
    "NRT": "JP", "KIX": "JP", "FUK": "JP", "OKA": "JP", "ITM": "JP", "NGO": "JP", "HND": "JP",
    // 香港
    "HKG": "HK",
    // 韩国
    "ICN": "KR", "SEL": "KR", "CJU": "KR", "PUS": "KR",
    // 加拿大
    "YYZ": "CA", "YVR": "CA", "YUL": "CA", "YOW": "CA", "YYC": "CA", "YEG": "CA", "YWG": "CA", "YHZ": "CA", "YQB": "CA",
    // 新加坡
    "SIN": "SG",
    // 美国
    "LAX": "US", "SFO": "US", "SEA": "US", "SJC": "US", "PDX": "US", "SAN": "US", "LAS": "US",
    "PHX": "US", "SLC": "US", "DEN": "US", "DFW": "US", "IAH": "US", "HOU": "US", "AUS": "US",
    "SAT": "US", "MCI": "US", "OMA": "US", "STL": "US", "MSP": "US", "ORD": "US", "MDW": "US",
    "IND": "US", "CMH": "US", "DTW": "US", "CVG": "US", "CLE": "US", "PIT": "US", "ATL": "US",
    "CLT": "US", "MIA": "US", "TPA": "US", "JAX": "US", "MCO": "US", "BNA": "US", "MEM": "US",
    "MSY": "US", "RDU": "US", "PHL": "US", "BWI": "US", "IAD": "US", "DCA": "US", "EWR": "US",
    "JFK": "US", "LGA": "US", "BOS": "US", "BDL": "US", "BUF": "US", "RIC": "US", "ORF": "US",
    "GEG": "US", "BOI": "US", "ANC": "US", "HNL": "US", "SMF": "US", "FLL": "US", "CHS": "US",
]

// 区域代码 -> 中文名
let regionLabel: [String: String] = [
    "JP": "日本", "HK": "香港", "KR": "韩国", "CA": "加拿大", "SG": "新加坡", "US": "美国",
    "?": "未知",
]

// 区域优先级（用于最终排序，越靠前越优先）
let regionRank: [String: Int] = ["HK": 0, "JP": 1, "KR": 2, "CA": 3, "SG": 4, "US": 5, "?": 99]

// UI 里的可选区域（顺序即展示顺序）
let allRegionCodes: [String] = ["HK", "JP", "KR", "CA", "SG", "US"]
