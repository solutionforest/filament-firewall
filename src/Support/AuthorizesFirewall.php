<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Support;

use Closure;
use Filament\Facades\Filament;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Auth;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;

/**
 * Secure-by-default authorization:
 * - Viewing rules/events: any authenticated panel user unless a view ability/callback is configured.
 * - Managing (create/edit/delete rules, ban/allow/unban): DENIED until a manage (or view) ability/callback
 *   is explicitly configured via `authorizeManageUsing()` / `authorizeViewUsing()` or the
 *   `filament-firewall.authorization.manage` / `.view` config keys.
 */
final class AuthorizesFirewall
{
    public static function canView(): bool
    {
        if (FilamentFirewallPlugin::current()?->hasNoAccessibleScope() ?? false) {
            return false;
        }

        $callback = FilamentFirewallPlugin::current()?->getAuthorizeViewCallback();

        if ($callback instanceof Closure) {
            return self::evaluateCallback($callback);
        }

        $ability = self::configAbility('view');

        if ($ability === null) {
            return self::currentUser() instanceof Authenticatable;
        }

        return self::allows($ability);
    }

    public static function canManage(): bool
    {
        if (FilamentFirewallPlugin::current()?->hasNoAccessibleScope() ?? false) {
            return false;
        }

        $callback = FilamentFirewallPlugin::current()?->getAuthorizeManageCallback();

        if ($callback instanceof Closure) {
            return self::evaluateCallback($callback);
        }

        $ability = self::configAbility('manage') ?? self::configAbility('view');

        // Nothing configured: deny management rather than letting every panel user edit the firewall.
        return $ability !== null && self::allows($ability);
    }

    /**
     * Whether any manage authorization (callback or Gate ability) has been configured for the current panel.
     */
    public static function isManageConfigured(): bool
    {
        return FilamentFirewallPlugin::current()?->getAuthorizeManageCallback() instanceof Closure
            || self::configAbility('manage') !== null
            || self::configAbility('view') !== null;
    }

    /**
     * Notice shown to viewers when management is disabled because no authorization has been configured.
     */
    public static function manageNotice(): ?string
    {
        if (self::isManageConfigured() || ! self::canView()) {
            return null;
        }

        $key = 'filament-firewall::filament-firewall.authorization.manage_not_configured';
        $translated = trans($key);

        return is_string($translated) && $translated !== $key
            ? $translated
            : 'Read-only: managing firewall rules is disabled until you configure authorizeManageUsing() on the plugin or the filament-firewall.authorization.manage Gate ability.';
    }

    /**
     * Check a Gate ability for the current user. A null/empty ability never grants access on its own.
     */
    public static function allows(?string $ability): bool
    {
        if ($ability === null || trim($ability) === '') {
            return false;
        }

        $user = self::currentUser();

        return $user instanceof Authenticatable
            && method_exists($user, 'can')
            && (bool) $user->can($ability);
    }

    /**
     * @param  Closure(Authenticatable): bool  $callback
     */
    public static function userPasses(Closure $callback): bool
    {
        return self::evaluateCallback($callback);
    }

    /**
     * @param  Closure(Authenticatable): bool  $callback
     */
    private static function evaluateCallback(Closure $callback): bool
    {
        $user = self::currentUser();

        return $user instanceof Authenticatable && (bool) $callback($user);
    }

    private static function currentUser(): ?Authenticatable
    {
        if (Filament::getCurrentPanel() !== null) {
            $panelUser = Filament::auth()->user();

            if ($panelUser instanceof Authenticatable) {
                return $panelUser;
            }
        }

        return Auth::user();
    }

    private static function configAbility(string $key): ?string
    {
        $value = config("filament-firewall.authorization.{$key}");

        return is_string($value) && trim($value) !== '' ? trim($value) : null;
    }
}
