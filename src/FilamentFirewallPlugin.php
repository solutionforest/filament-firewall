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
            return null;
        }

        $scope = ($this->scopeUsing)();

        return is_string($scope) && trim($scope) !== '' ? trim($scope) : null;
    }

    public function register(Panel $panel): void
    {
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
