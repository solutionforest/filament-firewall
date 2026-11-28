<?php

declare(strict_types=1);

use Filament\Actions\DeleteAction;
use Filament\Actions\DeleteBulkAction;
use Filament\Actions\EditAction;
use Filament\Facades\Filament;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource\Pages\ManageFirewallRules;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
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

describe('allowlist self-lockout guard', function (): void {
    beforeEach(function (): void {
        // Livewire test requests originate from 127.0.0.1: make it a regular (non-bypassed) client.
        config()->set('filament-firewall.bypass.ips', []);

        FilamentFirewallPlugin::get()
            ->protectPanel(FirewallMode::Allowlist)
            ->authorizeManageUsing(static fn (): bool => true);

        $this->ownRule = FirewallRule::query()->create(['ip' => '127.0.0.1', 'action' => RuleAction::Allow]);
    });

    it('refuses deleting the Allow rule that admits the current admin', function (): void {
        livewire(ManageFirewallRules::class)
            ->callTableAction(DeleteAction::class, $this->ownRule)
            ->assertNotified('Refused self-lockout');

        expect(FirewallRule::query()->whereKey($this->ownRule->id)->exists())->toBeTrue();
    });

    it('allows deleting it when another Allow rule still covers the admin', function (): void {
        FirewallRule::query()->create(['ip' => '127.0.0.0', 'prefix_size' => 8, 'action' => RuleAction::Allow]);

        livewire(ManageFirewallRules::class)->callTableAction(DeleteAction::class, $this->ownRule);

        expect(FirewallRule::query()->whereKey($this->ownRule->id)->exists())->toBeFalse();
    });

    it('refuses bulk deleting every Allow rule that admits the current admin', function (): void {
        $range = FirewallRule::query()->create(['ip' => '127.0.0.0', 'prefix_size' => 8, 'action' => RuleAction::Allow]);

        livewire(ManageFirewallRules::class)
            ->callTableBulkAction(DeleteBulkAction::class, [$this->ownRule, $range])
            ->assertNotified('Refused self-lockout');

        expect(FirewallRule::query()->whereKey([$this->ownRule->id, $range->id])->count())->toBe(2);
    });

    it('refuses editing the Allow rule into a deny, another IP, or an expired rule', function (array $data): void {
        livewire(ManageFirewallRules::class)
            ->callTableAction(EditAction::class, $this->ownRule, data: $data)
            ->assertHasTableActionErrors(['ip']);

        $fresh = $this->ownRule->fresh();
        expect($fresh?->ip)->toBe('127.0.0.1')
            ->and($fresh?->action)->toBe(RuleAction::Allow)
            ->and($fresh?->expires_at)->toBeNull();
    })->with([
        'switch to deny' => [['action' => RuleAction::Deny->value]],
        'move to another IP' => [['ip' => '198.51.100.1']],
        'expire it' => [['expires_at' => now()->subHour()->toDateTimeString()]],
    ]);

    it('still allows harmless edits such as widening the CIDR', function (): void {
        livewire(ManageFirewallRules::class)
            ->callTableAction(EditAction::class, $this->ownRule, data: ['ip' => '127.0.0.0', 'prefix_size' => 8, 'reason' => 'office'])
            ->assertHasNoTableActionErrors();

        expect($this->ownRule->fresh()?->prefix_size)->toBe(8);
    });

    it('does not guard Allow rules when the panel is not in Allowlist mode', function (): void {
        FilamentFirewallPlugin::get()->protectPanel(FirewallMode::Protect);

        livewire(ManageFirewallRules::class)->callTableAction(DeleteAction::class, $this->ownRule);

        expect(FirewallRule::query()->whereKey($this->ownRule->id)->exists())->toBeFalse();
    });
});
