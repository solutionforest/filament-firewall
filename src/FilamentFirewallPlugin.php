<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall;

use Closure;
use Filament\Contracts\Plugin;
use Filament\Facades\Filament;
use Filament\Panel;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Http\Request;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource;
use SolutionForest\FilamentFirewall\Middleware\AllowlistPanelFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectPanelWithFirewall;
use SolutionForest\FilamentFirewall\Middleware\SecurityHeaders;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;

/**
 * Multi-panel, multi-tenant Filament v5 plugin for Solution Forest Filament Firewall.
 */
class FilamentFirewallPlugin implements Plugin
{
    protected bool $rulesResourceEnabled = true;

    protected bool $eventsResourceEnabled = true;

    protected bool $aiReviewsResourceEnabled = true;

    protected ?FirewallMode $panelFirewallMode = null;

    protected bool $panelSecurityHeaders = false;

    protected ?string $navigationGroup = null;

    protected ?int $rulesNavigationSort = null;

    protected ?int $eventsNavigationSort = null;

    protected ?int $aiReviewsNavigationSort = null;

    /** @var (Closure(Authenticatable): bool)|null */
    protected ?Closure $authorizeViewUsing = null;

    /** @var (Closure(Authenticatable): bool)|null */
    protected ?Closure $authorizeManageUsing = null;

    /** @var (Closure(): ?string)|null */
    protected ?Closure $scopeUsing = null;

    /** @var array<string, string>|(Closure(): array<string, string>)|null */
    protected array|Closure|null $scopes = null;

    protected bool $resolvesScopeByHost = false;

    /** @var (Closure(Authenticatable): bool)|null */
    protected ?Closure $manageAllScopesUsing = null;

    public function getId(): string
    {
        return 'filament-firewall';
    }

    public function rulesResource(bool $condition = true): static
    {
        $this->rulesResourceEnabled = $condition;

        return $this;
    }

    public function eventsResource(bool $condition = true): static
    {
        $this->eventsResourceEnabled = $condition;

        return $this;
    }

    /**
     * Show the AI Review resource on this panel (it only appears while `filament-firewall.ai.enabled` is true).
     */
    public function aiReviewsResource(bool $condition = true): static
    {
        $this->aiReviewsResourceEnabled = $condition;

        return $this;
    }

    public function protectPanel(FirewallMode $mode = FirewallMode::Protect, bool $securityHeaders = false): static
    {
        $this->panelFirewallMode = $mode;
        $this->panelSecurityHeaders = $securityHeaders;

        return $this;
    }

    public function navigationGroup(?string $group): static
    {
        $this->navigationGroup = $group;

        return $this;
    }

    public function navigationSort(?int $rulesSort, ?int $eventsSort = null, ?int $aiReviewsSort = null): static
    {
        $this->rulesNavigationSort = $rulesSort;
        $this->eventsNavigationSort = $eventsSort ?? ($rulesSort !== null ? $rulesSort + 1 : null);
        $this->aiReviewsNavigationSort = $aiReviewsSort ?? ($this->eventsNavigationSort !== null ? $this->eventsNavigationSort + 1 : null);

        return $this;
    }

    /**
     * @param  (Closure(Authenticatable): bool)|null  $callback
     */
    public function authorizeViewUsing(?Closure $callback): static
    {
        $this->authorizeViewUsing = $callback;

        return $this;
    }

    /**
     * @param  (Closure(Authenticatable): bool)|null  $callback
     */
    public function authorizeManageUsing(?Closure $callback): static
    {
        $this->authorizeManageUsing = $callback;

        return $this;
    }

    /**
     * Optional callback returning the active scope string for this panel (e.g. `site:42` in a multi-tenant panel,
     * or `null` for global rules).
     *
     * @param  (Closure(): ?string)|null  $callback
     */
    public function scopeUsing(?Closure $callback): static
    {
        $this->scopeUsing = $callback;

        return $this;
    }

    /**
     * Scopes (sites, tenants, subdomains...) an admin can pick from when managing rules in this panel, as
     * `scope => label`. When set, the resources list rules for every listed scope plus global rules, show an
     * "Applies to" column/filter, and the rule form gets an "Applies to" select prefilled with the current scope.
     *
     * @param  array<string, string>|(Closure(): array<string, string>)|null  $scopes
     */
    public function scopes(array|Closure|null $scopes): static
    {
        $this->scopes = $scopes;

        return $this;
    }

    /**
     * Shortcut for one codebase serving several (sub)domains: each host gets its own `host:<domain>` scope.
     * Pass a list of hosts or `host => label`. Unless an app-wide resolver is already registered, requests to a
     * listed host are evaluated with that host's rules (plus global rules); other hosts use global rules only.
     *
     * @param  array<int|string, string>  $domains
     */
    public function domains(array $domains): static
    {
        $scopes = [];

        foreach ($domains as $key => $value) {
            $host = is_string($key) ? $key : $value;
            $label = is_string($key) ? $value : $host;
            $scopes[self::hostScope($host)] = $label;
        }

        $this->scopes = $scopes;
        $this->resolvesScopeByHost = true;

        return $this;
    }

    /**
     * Decide per user who may manage every scope listed in `scopes()` / `domains()` (e.g. a super admin).
     * Everyone else is locked to the scope of the domain they are browsing: they only see and create that
     * domain's rules, and the firewall pages are hidden on hosts that are not listed.
     * Without this callback, every authorized user manages all listed scopes.
     *
     * @param  (Closure(Authenticatable): bool)|null  $callback
     */
    public function manageAllScopesUsing(?Closure $callback): static
    {
        $this->manageAllScopesUsing = $callback;

        return $this;
    }

    public function canManageAllScopes(): bool
    {
        if (! $this->manageAllScopesUsing instanceof Closure) {
            return true;
        }

        return AuthorizesFirewall::userPasses($this->manageAllScopesUsing);
    }

    /**
     * True when scopes are configured but the current user may only manage the scope of the current domain.
     */
    public function isLockedToCurrentScope(): bool
    {
        return ! $this->hasScopeResolver() && $this->getScopeOptions() !== [] && ! $this->canManageAllScopes();
    }

    /**
     * A locked user on a host that is not one of the configured scopes has nothing they may manage.
     */
    public function hasNoAccessibleScope(): bool
    {
        return $this->isLockedToCurrentScope() && $this->resolvePanelScope() === null;
    }

    public static function hostScope(string $host): string
    {
        return 'host:'.strtolower(trim($host));
    }

    /**
     * Whether the current user picks from several scopes in this panel (see `manageAllScopesUsing()`).
     */
    public function managesScopes(): bool
    {
        return $this->getScopeOptions() !== [] && $this->canManageAllScopes();
    }

    /**
     * @return array<string, string>
     */
    public function getScopeOptions(): array
    {
        $scopes = $this->scopes instanceof Closure ? ($this->scopes)() : $this->scopes;

        if (! is_array($scopes)) {
            return [];
        }

        $options = [];

        foreach ($scopes as $scope => $label) {
            $scope = trim((string) $scope);

            if ($scope !== '') {
                $options[$scope] = $label !== '' ? $label : $scope;
            }
        }

        return $options;
    }

    /**
     * Human label for a stored scope (`null` = global rule that applies everywhere).
     */
    public function scopeLabel(?string $scope): string
    {
        if ($scope === null) {
            return self::globalScopeLabel();
        }

        return $this->getScopeOptions()[$scope] ?? $scope;
    }

    public static function globalScopeLabel(): string
    {
        $translated = trans('filament-firewall::filament-firewall.scope.global');

        return is_string($translated) && $translated !== 'filament-firewall::filament-firewall.scope.global'
            ? $translated
            : 'Everywhere (global)';
    }

    /**
     * Scopes the resources may show: every configured scope plus this panel's own scope.
     *
     * @return list<string>
     */
    public function visibleScopes(): array
    {
        $scopes = array_keys($this->getScopeOptions());
        $own = $this->resolvePanelScope();

        if ($own !== null && ! in_array($own, $scopes, true)) {
            $scopes[] = $own;
        }

        return $scopes;
    }

    /**
     * Scope the "Applies to" select is prefilled with: the scope of the request the admin is on, when listed.
     */
    public function defaultFormScope(): ?string
    {
        $current = $this->resolveFirewallScope();

        return $current !== null && array_key_exists($current, $this->getScopeOptions()) ? $current : null;
    }

    /**
     * Whether a rule stored with `$scope` is evaluated for the admin's own current request.
     */
    public function scopeAffectsCurrentRequest(?string $scope): bool
    {
        return $scope === null || $scope === $this->resolveFirewallScope();
    }

    public function hasRulesResource(): bool
    {
        return $this->rulesResourceEnabled;
    }

    public function hasEventsResource(): bool
    {
        return $this->eventsResourceEnabled;
    }

    public function hasAiReviewsResource(): bool
    {
        return $this->aiReviewsResourceEnabled;
    }

    public function getNavigationGroup(): ?string
    {
        if ($this->navigationGroup !== null) {
            return $this->navigationGroup;
        }

        $configured = config('filament-firewall.navigation.group', 'Security');

        return is_string($configured) && trim($configured) !== '' ? trim($configured) : null;
    }

    public function getRulesNavigationSort(): ?int
    {
        if ($this->rulesNavigationSort !== null) {
            return $this->rulesNavigationSort;
        }

        $configured = config('filament-firewall.navigation.rules_sort', 90);

        return is_int($configured) ? $configured : (is_numeric($configured) ? (int) $configured : 90);
    }

    public function getEventsNavigationSort(): ?int
    {
        if ($this->eventsNavigationSort !== null) {
            return $this->eventsNavigationSort;
        }

        $configured = config('filament-firewall.navigation.events_sort', 91);

        return is_int($configured) ? $configured : (is_numeric($configured) ? (int) $configured : 91);
    }

    public function getAiReviewsNavigationSort(): ?int
    {
        if ($this->aiReviewsNavigationSort !== null) {
            return $this->aiReviewsNavigationSort;
        }

        $configured = config('filament-firewall.navigation.ai_reviews_sort', 92);

        return is_int($configured) ? $configured : (is_numeric($configured) ? (int) $configured : 92);
    }

    /**
     * @return (Closure(Authenticatable): bool)|null
     */
    public function getAuthorizeViewCallback(): ?Closure
    {
        return $this->authorizeViewUsing;
    }

    /**
     * @return (Closure(Authenticatable): bool)|null
     */
    public function getAuthorizeManageCallback(): ?Closure
    {
        return $this->authorizeManageUsing ?? $this->authorizeViewUsing;
    }

    public function hasScopeResolver(): bool
    {
        return $this->scopeUsing instanceof Closure;
    }

    public function getPanelFirewallMode(): ?FirewallMode
    {
        return $this->panelFirewallMode;
    }

    /**
     * Scope the panel firewall middleware evaluates with: this panel's scopeUsing() when set,
     * otherwise the global FilamentFirewall::resolveScopeUsing() resolver.
     */
    public function resolveFirewallScope(?Request $request = null): ?string
    {
        if ($this->hasScopeResolver()) {
            return $this->resolvePanelScope();
        }

        return app(FilamentFirewall::class)->resolveScope($request ?? request());
    }

    public function resolvePanelScope(): ?string
    {
        if (! $this->scopeUsing instanceof Closure) {
            if (! $this->isLockedToCurrentScope()) {
                return null;
            }

            $current = app(FilamentFirewall::class)->resolveScope(request());

            return $current !== null && array_key_exists($current, $this->getScopeOptions()) ? $current : null;
        }

        $scope = ($this->scopeUsing)();

        return is_string($scope) && trim($scope) !== '' ? trim($scope) : null;
    }

    public function register(Panel $panel): void
    {
        $firewall = app(FilamentFirewall::class);

        if ($this->resolvesScopeByHost && ! $firewall->hasScopeResolver()) {
            $firewall->resolveScopeUsing(function (Request $request): ?string {
                $scope = self::hostScope($request->getHost());

                return array_key_exists($scope, $this->getScopeOptions()) ? $scope : null;
            });
        }

        $resources = [];

        if ($this->rulesResourceEnabled) {
            $resources[] = FirewallRuleResource::class;
        }

        if ($this->eventsResourceEnabled) {
            $resources[] = FirewallEventResource::class;
        }

        // Registered regardless of ai.enabled so toggling the env flag needs no panel change; canAccess() hides it.
        if ($this->aiReviewsResourceEnabled) {
            $resources[] = FirewallAiReviewResource::class;
        }

        if ($resources !== []) {
            $panel->resources($resources);
        }

        $middleware = [];

        // Panel-aware variants evaluate with this panel's scopeUsing() (falling back to the global resolver).
        if ($this->panelFirewallMode === FirewallMode::Allowlist) {
            $middleware[] = AllowlistPanelFirewall::class;
        } elseif ($this->panelFirewallMode === FirewallMode::Protect) {
            $middleware[] = ProtectPanelWithFirewall::class;
        }

        if ($this->panelSecurityHeaders) {
            $middleware[] = SecurityHeaders::class;
        }

        if ($middleware !== []) {
            $panel->middleware($middleware);
        }
    }

    public function boot(Panel $panel): void
    {
        //
    }

    public static function make(): static
    {
        /** @var static $plugin */
        $plugin = app(static::class);

        return $plugin;
    }

    public static function get(): static
    {
        /** @var static $plugin */
        $plugin = filament(static::make()->getId());

        return $plugin;
    }

    /**
     * Return this plugin for the active Filament panel, or null when no panel is active
     * or the active panel does not register FilamentFirewallPlugin.
     */
    public static function current(): ?static
    {
        $panel = Filament::getCurrentPanel();

        if (! $panel instanceof Panel) {
            return null;
        }

        $id = static::make()->getId();

        if (! $panel->hasPlugin($id)) {
            return null;
        }

        $plugin = $panel->getPlugin($id);

        return $plugin instanceof static ? $plugin : null;
    }
}
