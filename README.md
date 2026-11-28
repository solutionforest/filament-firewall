# Filament Firewall

[![PHP 8.3 | 8.4](https://img.shields.io/badge/PHP-8.3%20%7C%208.4-777bb4)](https://php.net)
[![Laravel 12 | 13](https://img.shields.io/badge/Laravel-12%20%7C%2013-ff2d20)](https://laravel.com)
[![Filament 5](https://img.shields.io/badge/Filament-5-f59e0b)](https://filamentphp.com)
[![PHPStan Level 10](https://img.shields.io/badge/PHPStan-level%2010-2a5ea7)](https://phpstan.org)
[![License MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Standalone, cache-first, Octane-safe, multi-panel & multi-tenant firewall for Laravel 12/13 and Filament 5.**

Rebuilt from the ground up in **v5.0** with zero third-party firewall dependencies:

- **Cache-first & Octane-safe:** Compiled IPv4/IPv6 CIDR rules and auto-ban counters live in Laravel Cache (0 SQL queries on hot/attack paths; immediate cache invalidation when rules change; zero `Set-Cookie` / session touches so CDN edge caching stays intact).
- **Dual modes:**
  - **Protect mode (`filament-firewall.protect`):** Default for public sites & apps — allows visitors while blocking deny rules, fail2ban auto-bans, scanner probes (`wp-login.php`, `.env`, `.git`, path traversal, etc.), and excessive origin traffic.
  - **Allowlist mode (`filament-firewall.allowlist` / `WhitelistRangeMiddleware`):** Deny-by-default for locking down `/admin` panels to office/VPN IPs.
- **IPv4 & IPv6 CIDR rules:** `/0`–`/32` (IPv4) and `/0`–`/128` (IPv6), temporary bans (`expires_at`), notes, and a **self-lockout guard** preventing admins from banning their own IP.
- **Security headers (`filament-firewall.headers`):** `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `HSTS` (HTTPS only), and `X-Frame-Options` (skipped when `Content-Security-Policy` already defines `frame-ancestors`).
- **Multi-panel & multi-tenant native:** Independent per-panel resource toggles, per-panel Gate/closure authorization (`authorizeViewUsing` / `authorizeManageUsing`), custom auth guards, and optional tenant/site scoping (`scopeUsing` + `FilamentFirewall::resolveScopeUsing`).
- **Pairs with [`solution-forest/filament-loginguard`](https://github.com/solutionforest/filament-loginguard):** Optionally auto-bans IPs at the firewall layer when `LoginLockedOut` fires.

## Installation

```bash
composer require solution-forest/filament-firewall:^5.0
php artisan filament-firewall:install
```

Register the plugin on any Filament v5 panel:

```php
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;

public function panel(Panel $panel): Panel
{
    return $panel
        ->plugin(
            FilamentFirewallPlugin::make()
                ->protectPanel(FirewallMode::Protect, securityHeaders: true)
                ->authorizeViewUsing(fn ($user): bool => (bool) $user->is_super_admin)
                ->authorizeManageUsing(fn ($user): bool => (bool) $user->is_super_admin),
        );
}
```

### Multi-tenant / multi-site scoping

```php
// Scope HTTP middleware evaluation (e.g. in AppServiceProvider::boot):
FilamentFirewall::resolveScopeUsing(fn (Request $request): ?string => $site ? 'site:'.$site->id : null);

// Scope the Filament Resources to the active tenant:
FilamentFirewallPlugin::make()
    ->scopeUsing(fn (): ?string => Filament::getTenant() ? 'site:'.Filament::getTenant()->getKey() : null);
```

### Middleware aliases

- `filament-firewall.protect` (`ProtectWithFirewall`) — Protect mode (public & app routes)
- `filament-firewall.allowlist` (`AllowlistFirewall` / `WhitelistRangeMiddleware`) — Allowlist mode (admin/VPN routes)
- `filament-firewall.headers` (`SecurityHeaders`) — HTTP security headers

### Artisan commands

```bash
php artisan filament-firewall:unban 203.0.113.10 [--scope=site:1]
php artisan filament-firewall:cleanup [--days=30]
```

## Upgrading from v4.x

- `akaunting/laravel-firewall` has been removed; v5.0 ships its own `filament_firewall_rules` and `filament_firewall_events` tables (run `php artisan migrate`).
- `WhitelistRangeMiddleware` remains available as a backwards-compatible subclass of `AllowlistFirewall`.
- `FilamentFirewall::withinWhitelist()` / `withinBlackList()` are replaced by `withinAllowlist()` / `withinBlocklist()`.
