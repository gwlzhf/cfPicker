# CF Picker

独立的 macOS CF IP 选择程序。输入目标域名后，程序会自动识别其边缘服务商，扫描公开 IP 段并进行连接测试，按区域和延迟筛选更快、更稳定的节点。

## 功能

- 默认目标域名为 `cloudflare.com`，也支持任意自定义域名
- 自动识别 Cloudflare、Fastly、Google、AWS、Azure 等边缘服务商
- 支持香港、日本、韩国、加拿大、新加坡、美国等区域筛选
- 并发扫描、端到端连接测试和多轮稳定性验证
- 可选 IPv6 扫描和下载测速
- 导出 CSV 优选结果
- 生成并写入 `/etc/hosts`，写入前自动备份原文件
- 内置 GitHub 常用域名优选功能

## 使用

1. 打开 `CFIPPicker.app`。
2. 在“目标域名”中输入需要测试的域名，默认值为 `cloudflare.com`。
3. 选择目标区域和测试参数，点击“开始优选”。
4. 在结果区查看节点，或导出 CSV / hosts 配置。

写入 `/etc/hosts` 时，macOS 会请求管理员授权；也可以只导出配置文件，手动处理。

## 系统要求

- macOS 13 或更高版本
- Apple Silicon 或 Intel Mac

## 隐私说明

运行时只会根据用户输入的域名进行 DNS、HTTP 和 TLS 连接测试，并访问相关服务商公开的 IP 段接口。

## 致谢

- 部分实现参考 [CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest/)
- 感谢 [OpenCode](https://opencode.ai/go?ref=YC7YFFM0SR) 协助项目开发，开发者可通过邀请链接注册使用。
