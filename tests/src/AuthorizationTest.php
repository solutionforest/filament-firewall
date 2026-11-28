<?php

declare(strict_types=1);

use Filament\Facades\Filament;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Gate;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource\Pages\ManageFirewallRules;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

use function Pest\Livewire\livewire;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.authorization.view', null);
    config()->set('filament-firewall.authorization.manage', null);
    Filament::setCurrentPanel(Filament::getPanel('admin'));
});

function makePanelUser(bool $superAdmin = false): TestUser
{
    return TestUser::query()->create([
        'name' => 'User',
        'email' => uniqid('u', true).'@example.test',
        'password' => bcrypt('secret'),
        'is_super_admin' => $superAdmin,
    ]);
}

it('lets authenticated panel users view but denies managing when no authorization is configured', function (): void {
    expect(FirewallRuleResource::canAccess())->toBeFalse();

    $this->actingAs(makePanelUser());
    $rule = FirewallRule::query()->create(['ip' => '203.0.113.5', 'action' => RuleAction::Deny]);

    expect(FirewallRuleResource::canAccess())->toBeTrue()
        ->and(FirewallEventResource::canAccess())->toBeTrue()
        ->and(FirewallRuleResource::canCreate())->toBeFalse()
        ->and(FirewallRuleResource::canEdit($rule))->toBeFalse()
        ->and(FirewallRuleResource::canDelete($rule))->toBeFalse()
        ->and(FirewallRuleResource::canDeleteAny())->toBeFalse();

    livewire(ManageFirewallRules::class)
        ->assertSuccessful()
        ->assertSee('Read-only')
        ->assertActionHidden('create');
});

it('allows managing once a Gate ability is configured', function (): void {
    Gate::define('manage-firewall', static fn (Authenticatable $user): bool => $user instanceof TestUser && $user->is_super_admin);
    config()->set('filament-firewall.authorization.manage', 'manage-firewall');

    $this->actingAs(makePanelUser());
    expect(FirewallRuleResource::canCreate())->toBeFalse();

    $this->actingAs(makePanelUser(superAdmin: true));
    expect(FirewallRuleResource::canCreate())->toBeTrue();

    livewire(ManageFirewallRules::class)
        ->assertDontSee('Read-only')
        ->assertActionVisible('create');
});

it('allows managing once a plugin manage callback is configured', function (): void {
    FilamentFirewallPlugin::get()->authorizeManageUsing(static fn (Authenticatable $user): bool => true);

    $this->actingAs(makePanelUser());

    expect(FirewallRuleResource::canCreate())->toBeTrue();
});
