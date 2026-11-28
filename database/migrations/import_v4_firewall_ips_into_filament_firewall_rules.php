<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Schema;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\RuleRepository;
use SolutionForest\FilamentFirewall\Support\IpAddress;

/**
 * Upgrade path from filament-firewall v4.x (akaunting/laravel-firewall `firewall_ips` table).
 *
 * Copies every non-deleted v4 row into `filament_firewall_rules` as a global rule with source `v4_import`
 * (`blocked = true` → deny, `blocked = false` → allow, ip + prefix_size preserved). Idempotent: rows that were
 * already imported are skipped, so the migration is safe to re-run. The v4 table is never modified or dropped.
 */
return new class extends Migration
{
    private const string LEGACY_TABLE = 'firewall_ips';

    private const string RULES_TABLE = 'filament_firewall_rules';

    public function up(): void
    {
        if (! Schema::hasTable(self::LEGACY_TABLE) || ! Schema::hasTable(self::RULES_TABLE)) {
            return;
        }

        $hasPrefix = Schema::hasColumn(self::LEGACY_TABLE, 'prefix_size');
        $hasBlocked = Schema::hasColumn(self::LEGACY_TABLE, 'blocked');
        $hasDeletedAt = Schema::hasColumn(self::LEGACY_TABLE, 'deleted_at');
        $imported = 0;

        $query = DB::table(self::LEGACY_TABLE);

        if ($hasDeletedAt) {
            $query->whereNull('deleted_at');
        }

        $query->chunkById(500, function ($rows) use ($hasPrefix, $hasBlocked, &$imported): void {
            $now = now();
            $inserts = [];

            foreach ($rows as $row) {
                $attributes = (array) $row;
                $rawIp = $attributes['ip'] ?? null;

                if (! is_string($rawIp) || ! IpAddress::isValid($rawIp)) {
                    continue;
                }

                $ip = IpAddress::normalize($rawIp);
                $rawPrefix = $hasPrefix ? ($attributes['prefix_size'] ?? null) : null;
                $prefix = is_numeric($rawPrefix) ? (int) $rawPrefix : null;

                if ($prefix !== null && ($prefix < 0 || $prefix > IpAddress::maxPrefixLength($ip))) {
                    continue;
                }

                // akaunting/laravel-firewall defaults `blocked` to true.
                $blocked = ! $hasBlocked || (bool) ($attributes['blocked'] ?? true);
                $action = $blocked ? 'deny' : 'allow';

                $exists = DB::table(self::RULES_TABLE)
                    ->whereNull('scope')
                    ->where('ip', $ip)
                    ->where('prefix_size', $prefix)
                    ->where('action', $action)
                    ->where('source', FirewallRule::SOURCE_V4_IMPORT)
                    ->exists();

                $key = $ip.'/'.($prefix ?? '').'/'.$action;

                if ($exists || isset($inserts[$key])) {
                    continue;
                }

                $inserts[$key] = [
                    'scope' => null,
                    'ip' => $ip,
                    'prefix_size' => $prefix,
                    'action' => $action,
                    'source' => FirewallRule::SOURCE_V4_IMPORT,
                    'reason' => 'Imported from v4 firewall_ips #'.(is_scalar($attributes['id'] ?? null) ? (string) $attributes['id'] : '?'),
                    'expires_at' => null,
                    'created_at' => $now,
                    'updated_at' => $now,
                ];
            }

            if ($inserts !== []) {
                DB::table(self::RULES_TABLE)->insert(array_values($inserts));
                $imported += count($inserts);
            }
        });

        if ($imported > 0) {
            $this->invalidateRuleCache();
        }
    }

    public function down(): void
    {
        if (! Schema::hasTable(self::RULES_TABLE)) {
            return;
        }

        DB::table(self::RULES_TABLE)->where('source', FirewallRule::SOURCE_V4_IMPORT)->delete();

        $this->invalidateRuleCache();
    }

    private function invalidateRuleCache(): void
    {
        try {
            app(RuleRepository::class)->invalidate();
        } catch (Throwable) {
            // The compiled rule cache expires on its own (cache.rules_ttl_seconds) if the store is unavailable here.
        }
    }
};
