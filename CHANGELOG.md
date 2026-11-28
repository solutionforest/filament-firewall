# Changelog

All notable changes to `filament-firewall` will be documented in this file.

## 5.0.1 - 2026-11-28

### Security

- **Client IP spoofing when the app trusts every proxy** (Laravel `TrustProxies::at('*')`, automatic on Laravel
  Cloud): `$request->ip()` is then the client-controlled left-most `X-Forwarded-For` entry, so deny rules, bans
  and rate limits could be bypassed, and victims framed into bans. The firewall now starts from `REMOTE_ADDR`
  in that case and walks the header past `filament-firewall.trusted_proxies` only.
- Trusted proxies / load balancers are never auto-banned (a banned load balancer blocked every visitor).
- Warns (at most hourly) when every proxy is trusted but `filament-firewall.trusted_proxies` is empty.

## 5.0.0 - 2026-11-28

Standalone rewrite for Filament 5 (no `akaunting/laravel-firewall`). See the README "Upgrading from v4.x" guide.

### Breaking changes

- Requires PHP 8.3+, Laravel 12/13, Filament 5. `akaunting/laravel-firewall` is no longer a dependency.
- New `filament_firewall_rules` / `filament_firewall_events` tables replace `firewall_ips`. An idempotent migration
  imports v4 rows (`blocked` → deny/allow, source `v4_import`) and leaves `firewall_ips` untouched.
- New config file layout; the v4 `models` / `resources` keys are gone (`skip_whitelist_range` and `firewall.whitelist`
  are still honoured as bypass IPs).
- `withinWhitelist()` / `withinBlackList()` renamed to `withinAllowlist()` / `withinBlocklist()`;
  `getWhiteList()`, `getBlackList()`, `getFirewallIpModel()`, `Models\Ip` and `FirewallIpResource` removed.
- Managing firewall rules is denied by default until `authorizeManageUsing()` / `authorization.manage` is configured;
  viewing requires an authenticated panel user.
- `unban()` only removes temporary bans (`auto_ban`, `loginguard`, `ban`) in exactly the given scope.
- `FilamentFirewall::ban()` defaults to the new `ban` source.

### Added

- Protect mode middleware with probe blocking, auto-ban (IPv6 per `/64`), rate limiting and blocked-request logging.
- Allowlist mode (`WhitelistRangeMiddleware` kept as an alias), security headers middleware (HSTS on HTTPS by default).
- Multi-panel / multi-tenant scoping; `protectPanel()` evaluates with the panel's `scopeUsing()`.
- Self-lockout guards for Deny rules and for deleting/editing the Allow rule that admits you on Allowlist panels.
- Warning log when a bypass IP sends `X-Forwarded-For` from an untrusted peer.
- `filament-firewall:unban` and `filament-firewall:cleanup` commands (cleanup scheduled daily by default).

## 3.0.1 - 2025-08-13

### What's Changed in 3.0.1

#### 🔧 Other Changes

* chore: change minimum stability from beta to stable in composer.json

### Installation

```bash
composer require solution-forest/filament-firewall:^3.0.1

```
## Release 3.0.0 - 2025-08-01

### Support Filament v4 🚀

### Installation

```bash
composer require solution-forest/tab-layout-plugin:^3.0.0


```
## 2.0.4 - 2025-08-01

### 🐛 Bug Fixes

- `addMyIp` while with tenant
- Adding error message for `addMyIp` action

### What's Changed

#### Other Changes

* Bump aglipanci/laravel-pint-action from 2.5 to 2.6 by @dependabot[bot] in https://github.com/solutionforest/filament-firewall/pull/12

### New Contributors

* @dependabot[bot] made their first contribution in https://github.com/solutionforest/filament-firewall/pull/12

**Full Changelog**: https://github.com/solutionforest/filament-firewall/compare/2.0.3...2.0.4
