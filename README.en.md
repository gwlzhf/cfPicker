# CF Picker

An independent macOS application for selecting fast and stable CF IP nodes. Enter a target domain and the app identifies its edge provider, tests public IP ranges, and ranks reachable nodes by region and latency.

## Features

- Defaults to `cloudflare.com` and supports any custom domain
- Detects Cloudflare, Fastly, Google, AWS, Azure, and other edge providers
- Region filters for Hong Kong, Japan, South Korea, Canada, Singapore, and the United States
- Concurrent scanning, end-to-end connection tests, and multi-round stability checks
- Optional IPv6 scanning and download speed tests
- CSV export for optimized results
- Hosts configuration generation and installation, with an automatic backup of `/etc/hosts`
- Built-in optimization for commonly used GitHub domains

## Usage

1. Open `CFIPPicker.app`.
2. Enter a target domain. The default is `cloudflare.com`.
3. Select regions and test parameters, then click the optimize button.
4. Review the results or export CSV / hosts configuration.

Installing hosts entries requires macOS administrator authorization. You can also export the configuration and apply it manually.

## Requirements

- macOS 13 or later
- Apple Silicon or Intel Mac

## Privacy

The application does not contain API keys, access tokens, passwords, or other private credentials. During operation, it performs DNS, HTTP, and TLS tests for the domain entered by the user and accesses public IP range endpoints provided by edge service providers.

## Acknowledgements

- Some implementation ideas were inspired by [CloudflareSpeedTest](https://github.com/XIU2/CloudflareSpeedTest/).
- Thanks to [OpenCode](https://opencode.ai/go?ref=YC7YFFM0SR) for assisting with the development of this project. Developers can register through the invitation link.
