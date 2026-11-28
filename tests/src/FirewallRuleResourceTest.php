<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource\Pages\ManageFirewallRules;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

use function Pest\Livewire\livewire;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', ['127.0.0.1', '::1']);
    config()->set('filament-firewall.authorization.manage', null);
    config()->set('filament-firewall.authorization.view', null);

    $this->actingAs(TestUser::query()->create([
        'name' => 'Admin',
        'email' => 'admin@example.test',
        'password' => bcrypt('secret'),
        'is_super_admin' => true,
    ]));

    Filament::setCurrentPanel(Filament::getPanel('admin'));
});

it('renders rules with an out-of-range stored prefix instead of throwing', function (): void {
    DB::table('filament_firewall_rules')->insert([
        'ip' => '203.0.113.9',
        'prefix_size' => 99,
        'action' => 'deny',
        'source' => FirewallRule::SOURCE_MANUAL,
        'created_at' => now(),
        'updated_at' => now(),
    ]);

    livewire(ManageFirewallRules::class)
        ->assertSuccessful()
        ->assertSee('203.0.113.9/99 (invalid prefix)');
});
