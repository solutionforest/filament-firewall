<?php

declare(strict_types=1);

use Filament\Actions\CreateAction;
use Filament\Facades\Filament;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Cache;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Facades\FilamentFirewall;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource\Pages\ListFirewallEvents;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource\Pages\ManageFirewallRules;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Tests\Fixtures\TestUser;

use function Pest\Livewire\livewire;

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.bypass.ips', []);
    config()->set('filament-firewall.rate_limit.enabled', false);
    FilamentFirewall::resolveScopeUsing(null);

    $this->actingAs(TestUser::query()->create([
        'name' => 'Admin',
        'email' => 'admin@example.test',
        'password' => bcrypt('secret'),
        'is_super_admin' => true,
    ]));

    $panel = Filament::getPanel('admin');
    Filament::setCurrentPanel($panel);

    // Livewire test requests are made to http://localhost from 127.0.0.1.
    FilamentFirewallPlugin::get()
        ->authorizeManageUsing(static fn (): bool => true)
        ->domains(['localhost' => 'Shop', 'api.example.test' => 'API'])
        ->register($panel);
});

afterEach(fn () => FilamentFirewall::resolveScopeUsing(null));

it('registers a host resolver for the configured domains only', function (): void {
    expect(FilamentFirewall::resolveScope(Request::create('http://API.example.test/x')))->toBe('host:api.example.test')
        ->and(FilamentFirewall::resolveScope(Request::create('http://localhost/x')))->toBe('host:localhost')
        ->and(FilamentFirewall::resolveScope(Request::create('http://other.example.test/x')))->toBeNull();
});

it('keeps an app-wide resolver registered before the plugin', function (): void {
    FilamentFirewall::resolveScopeUsing(static fn (): string => 'site:custom');

    FilamentFirewallPlugin::get()->domains(['localhost'])->register(Filament::getPanel('admin'));

    expect(FilamentFirewall::resolveScope(Request::create('http://localhost/x')))->toBe('site:custom');
});

it('lists global rules and rules of every managed domain, but not unmanaged scopes', function (): void {
    $global = FirewallRule::query()->create(['ip' => '192.0.2.1', 'action' => RuleAction::Deny]);
    $shop = FirewallRule::query()->create(['scope' => 'host:localhost', 'ip' => '192.0.2.2', 'action' => RuleAction::Deny]);
    $api = FirewallRule::query()->create(['scope' => 'host:api.example.test', 'ip' => '192.0.2.3', 'action' => RuleAction::Allow]);
    $other = FirewallRule::query()->create(['scope' => 'site:other', 'ip' => '192.0.2.4', 'action' => RuleAction::Deny]);

    livewire(ManageFirewallRules::class)
        ->assertCanSeeTableRecords([$global, $shop, $api])
        ->assertCanNotSeeTableRecords([$other])
        ->assertSee(['Shop', 'API', 'Everywhere (global)'])
        ->filterTable('scope', 'host:api.example.test')
        ->assertCanSeeTableRecords([$api])
        ->assertCanNotSeeTableRecords([$global, $shop])
        ->filterTable('scope', '__global__')
        ->assertCanSeeTableRecords([$global])
        ->assertCanNotSeeTableRecords([$shop, $api]);
});

it('prefills the create form with the domain the admin is browsing', function (): void {
    livewire(ManageFirewallRules::class)
        ->mountAction(CreateAction::class)
        ->assertSchemaStateSet(['scope' => 'host:localhost'], 'mountedActionSchema0')
        ->setActionData(['ip' => '198.51.100.7', 'action' => 'deny'])
        ->callMountedAction()
        ->assertHasNoActionErrors();

    expect(FirewallRule::query()->where('ip', '198.51.100.7')->value('scope'))->toBe('host:localhost');
});

it('creates rules for another domain or for every domain', function (?string $scope): void {
    livewire(ManageFirewallRules::class)
        ->callAction(CreateAction::class, data: ['scope' => $scope, 'ip' => '198.51.100.8', 'action' => 'deny'])
        ->assertHasNoActionErrors();

    expect(FirewallRule::query()->where('ip', '198.51.100.8')->value('scope'))->toBe($scope);
})->with([
    'other domain' => 'host:api.example.test',
    'global' => null,
]);

it('rejects a scope the panel does not manage', function (): void {
    livewire(ManageFirewallRules::class)
        ->callAction(CreateAction::class, data: ['scope' => 'site:other', 'ip' => '198.51.100.9', 'action' => 'deny'])
        ->assertHasActionErrors(['scope']);

    expect(FirewallRule::query()->where('ip', '198.51.100.9')->exists())->toBeFalse();
});

it('only applies the self-lockout guard to rules that affect the admin domain', function (): void {
    livewire(ManageFirewallRules::class)
        ->callAction(CreateAction::class, data: ['scope' => 'host:api.example.test', 'ip' => '127.0.0.1', 'action' => 'deny'])
        ->assertHasNoActionErrors();

    livewire(ManageFirewallRules::class)
        ->callAction(CreateAction::class, data: ['scope' => 'host:localhost', 'ip' => '127.0.0.1', 'action' => 'deny'])
        ->assertHasActionErrors(['ip']);

    livewire(ManageFirewallRules::class)
        ->callAction(CreateAction::class, data: ['scope' => null, 'ip' => '127.0.0.1', 'action' => 'deny'])
        ->assertHasActionErrors(['ip']);

    expect(FirewallRule::query()->where('ip', '127.0.0.1')->pluck('scope')->all())->toBe(['host:api.example.test']);
});

it('bans an IP from the blocked requests log on the domain where it was blocked', function (): void {
    $event = FirewallEvent::query()->create([
        'scope' => 'host:api.example.test',
        'ip' => '203.0.113.50',
        'reason' => FirewallEvent::REASON_PROBE,
        'method' => 'GET',
        'path' => '/.env',
        'status_code' => 404,
    ]);

    livewire(ListFirewallEvents::class)
        ->assertCanSeeTableRecords([$event])
        ->callTableAction('banIp', $event);

    expect(FirewallRule::query()->where('ip', '203.0.113.50')->value('scope'))->toBe('host:api.example.test');
});
