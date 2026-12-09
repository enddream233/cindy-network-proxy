# Network Proxy

Network proxy manager plugin for Cindy, supporting **Windows / macOS / Linux**. TUN-free: routes Cindy and terminals through HTTP / HTTPS / SOCKS proxies via user environment variables and launch arguments.

## Features

- **Proxy auto-detection**: scans system proxy, environment variables and common local proxy ports
- **Multi-protocol**: `http`, `https`, `socks`, `socks4a`, `socks5`, `socks5h`
- **Port reachability check** before applying, with an explicit force option
- **Connectivity probe**: TCP handshake + HTTP CONNECT / SOCKS5 tunnel + TLS probe with latency and HTTP status
- **Bypass rules (NO_PROXY)**: comma/semicolon/newline separated, normalized, always keeps `localhost`, `127.0.0.1`, `::1`
- **Auto-enable**: applies the proxy on every Cindy startup with an in-app notification; reconciles the environment variables whenever the plugin is launched
- **Force HTTP/1.1**: generates `--disable-http2` launch flags to mitigate disconnects behind some proxy gateways
- **Launch arguments & shortcut**: live `--proxy-server` / `--proxy-bypass-list` flags, create or remove a desktop shortcut that launches Cindy through the proxy
- **Proxy authentication**: username and password are stored apart, the password lives in secure OS storage and is bound to the protocol, host and port chosen when you saved it; plaintext HTTP/SOCKS authentication shows the proxy address and the risk first and needs your separate confirmation; credentials never go into environment variables, environment files or launchers
- **Two UI surfaces**: settings panel and sidebar app, Chinese / English

## Agent tools

`get_proxy_status` · `save_proxy_config` · `apply_proxy_env` · `test_proxy_connection` · `create_proxy_shortcut` · `set_proxy_auto_enable`

## How it works per platform

| Platform | Where environment variables are written | Extra mechanism |
|---|---|---|
| Windows | `HKCU\Environment` registry | Broadcasts `WM_SETTINGCHANGE` so new terminals inherit immediately |
| macOS | `~/.config/cindy/network-proxy.env` + a source line in shell rc files | `launchctl setenv` so newly launched GUI apps see it |
| Linux | Same env file + `~/.config/environment.d/90-cindy-network-proxy.conf` | environment.d is loaded by the systemd user session at next login |

- **New terminals, scripts and CLI tools** inherit them immediately; **Cindy itself must be restarted**
- Electron / Chromium networking does not read environment variables; launch Cindy from a shortcut with `--proxy-server` to proxy the app window itself
- System proxy detection: registry on Windows, `scutil --proxy` on macOS, `gsettings` (GNOME) on Linux
- Desktop shortcut: `.lnk` on Windows, `.command` (`open -a Cindy --args …`) on macOS, `.desktop` on Linux

## Requirements

- Cindy ≥ 0.1.166
- Windows 10 / 11, macOS or Linux

## Install

Install from the Cindy plugin marketplace, or via Forge for a local development build.

## Changelog

- **2.0.6**: fixes from review: `save_proxy_config` now returns a whitelisted view instead of the full config with raw mirror and target URLs; credentials use a pending authorization that only becomes usable after the password is stored and committed, so an unfinished binding can never supply a password; clearing the password invalidates the authorization before deleting it; the mirror confirmation dialog shows the effective source (clearing falls back to the official https://nodejs.org/dist); the sidebar title no longer says Windows-only
- **2.0.5**: password and authorized endpoint are submitted as one version (endpoint and version are registered first, then the password is stored; any failure rolls back and deletes the password); the test path verifies the version before reading the password and merges results into the latest config; saving config, applying environment variables and clearing the password all invalidate the old authorization; Agent-facing status, apply and test results now use field whitelists (mirror reports host only, no full config, raw URLs or generated scripts, and unparseable proxy values are never echoed); changing the Node.js mirror shows the effective source in a confirmation dialog first and mirrors are https-only with no credentials or query strings
- **2.0.4**: More hardening per review: credentials are bound only when the user saves or explicitly reauthorizes them, and changing the proxy scheme, host or port invalidates the old password even when the username is kept; status reports mirror URLs only as host and configured state; proxy failures return only a parsed status code or a fixed message and test results store just those fields, never raw responses; generated launch snippets and shortcuts accept only a proxy scheme, host and port and quote arguments per target shell
- **2.0.3**: Further hardening per continued review: the proxy password is bound to the protocol, host and port saved with it and is never used for a temporarily specified proxy; plaintext HTTP/SOCKS authentication does not send the password by default, and once enabled each send first shows the proxy address and the risk and needs a separate user confirmation; credentials are no longer written to user environment variables, environment files or launchers, and clearing the password also removes the saved username and binding; mirror and test URLs reject embedded credentials and URLs are masked in tool results and scripts; Windows shortcuts accept only a valid proxy host and port and serialize launch arguments one by one per Windows rules
- **2.0.2**: Security hardening per marketplace review: proxy auth passwords go to secure OS storage and never appear in tool results or generated scripts; applying with auth requires explicit user opt-in; Agent-driven proxy/shortcut changes require user confirmation; shortcuts are only overwritten or deleted when created by this plugin; macOS launchers and Linux environment files are safely serialized, CMD snippets removed; listing name no longer uses the reserved prefix
- **2.0.1**: fixed Linux `.desktop` Exec arguments not quoting reserved characters (`;` etc.) per the Desktop Entry spec; port check now returns a message on success too
- **2.0.0**: UI rework (settings-list interaction); added proxy auto-detection, port reachability checks, Cindy launch argument and desktop shortcut management; macOS / Linux support
- **1.1.x**: added the "enable on every startup" switch and in-app notification; fixed the timeout when writing Windows environment variables
- **1.0.0**: initial release

## Structure

```
ghost.json          Plugin manifest (tools, capabilities, UI resources)
main.js             Logic layer: tool calls, panel RPC, policy
node/worker.cjs     Node worker: environment variables, port/proxy probing, shortcuts
panel.html/js/css   Settings panel
ui/sidebar.html     Sidebar MCP App page
locales/            Chinese/English metadata
```

## Credits

- Design and feature ideas inspired by [agy-powertools](https://github.com/WhiteBr1ck/agy-powertools) by WhiteBr1ck and contributors, licensed under the MIT License.

## License

MIT License. See [LICENSE](LICENSE).
