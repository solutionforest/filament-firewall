<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\Schema;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Middleware\WhitelistRangeMiddleware;
use SolutionForest\FilamentFirewall\Models\FirewallRule;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.rate_limit.enabled', false);
});

function v4ImportMigration(): Migration
{
    /** @var Migration $migration */
    $migration = require __DIR__.'/../../database/migrations/import_v4_firewall_ips_into_filament_firewall_rules.php';

    return $migration;
}

function createV4FirewallIpsTable(): void
{
    // Shape of akaunting/laravel-firewall's table plus the v4 `prefix_size` column.
    Schema::create('firewall_ips', static function (Blueprint $table): void {
        $table->increments('id');
        $table->string('ip');
        $table->integer('prefix_size')->nullable();
        $table->integer('log_id')->nullable();
        $table->boolean('blocked')->default(1);
        $table->timestamps();
        $table->softDeletes();
    });

    DB::table('firewall_ips')->insert([
        ['ip' => '198.51.100.10', 'prefix_size' => null, 'blocked' => false, 'deleted_at' => null],
        ['ip' => '10.20.0.0', 'prefix_size' => 16, 'blocked' => false, 'deleted_at' => null],
        ['ip' => '203.0.113.0', 'prefix_size' => 24, 'blocked' => true, 'deleted_at' => null],
        ['ip' => '2001:0DB8::', 'prefix_size' => 32, 'blocked' => true, 'deleted_at' => null],
        ['ip' => '192.0.2.1', 'prefix_size' => null, 'blocked' => true, 'deleted_at' => now()],
        ['ip' => 'not-an-ip', 'prefix_size' => null, 'blocked' => true, 'deleted_at' => null],
    ]);
}

it('imports v4 firewall_ips rows into global v5 rules idempotently without dropping the v4 table', function (): void {
    createV4FirewallIpsTable();

    v4ImportMigration()->up();
    v4ImportMigration()->up();

    $rules = FirewallRule::query()->orderBy('id')->get();

    expect($rules)->toHaveCount(4)
        ->and($rules->pluck('source')->unique()->all())->toBe([FirewallRule::SOURCE_V4_IMPORT])
        ->and($rules->pluck('scope')->unique()->all())->toBe([null])
        ->and($rules->map(static fn (FirewallRule $rule): string => $rule->action->value.' '.$rule->cidr())->all())->toBe([
            'allow 198.51.100.10',
            'allow 10.20.0.0/16',
            'deny 203.0.113.0/24',
            'deny 2001:db8::/32',
        ])
        ->and(Schema::hasTable('firewall_ips'))->toBeTrue()
        ->and(DB::table('firewall_ips')->count())->toBe(6);
});

it('keeps v4 allowlisted users working through the legacy WhitelistRangeMiddleware after import', function (): void {
    createV4FirewallIpsTable();
    v4ImportMigration()->up();

    Route::middleware(WhitelistRangeMiddleware::class)->get('/ffw-v4-admin', fn () => 'ok');

    $this->get('/ffw-v4-admin', ['REMOTE_ADDR' => '198.51.100.10'])->assertOk();
    $this->get('/ffw-v4-admin', ['REMOTE_ADDR' => '10.20.3.4'])->assertOk();
    $this->get('/ffw-v4-admin', ['REMOTE_ADDR' => '203.0.113.5'])->assertForbidden();
});

it('is a no-op when no v4 table exists', function (): void {
    v4ImportMigration()->up();

    expect(FirewallRule::query()->count())->toBe(0);
});

it('honours legacy v4 skip_whitelist_range and firewall.whitelist config as bypass IPs', function (): void {
    Route::middleware(WhitelistRangeMiddleware::class)->get('/ffw-v4-legacy-config', fn () => 'ok');

    $this->get('/ffw-v4-legacy-config', ['REMOTE_ADDR' => '198.51.100.70'])->assertForbidden();

    config()->set('filament-firewall.skip_whitelist_range', ['198.51.100.70']);
    config()->set('firewall.whitelist', ['', '192.0.2.0/24']);

    $this->get('/ffw-v4-legacy-config', ['REMOTE_ADDR' => '198.51.100.70'])->assertOk();
    $this->get('/ffw-v4-legacy-config', ['REMOTE_ADDR' => '192.0.2.44'])->assertOk();
    expect(FirewallRule::query()->where('action', RuleAction::Allow)->count())->toBe(0);
});
