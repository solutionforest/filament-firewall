<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Support;

use Closure;
use Filament\Facades\Filament;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Support\Facades\Auth;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;

final class AuthorizesFirewall
{
    public static function canView(): bool
    {
        $callback = FilamentFirewallPlugin::current()?->getAuthorizeViewCallback();

        if ($callback instanceof Closure) {
            return self::evaluateCallback($callback);
        }

        return self::allows(self::configAbility('view'));
    }

    public static function canManage(): bool
    {
        $callback = FilamentFirewallPlugin::current()?->getAuthorizeManageCallback();

        if ($callback instanceof Closure) {
            return self::evaluateCallback($callback);
        }

        return self::allows(self::configAbility('manage') ?? self::configAbility('view'));
    }

    public static function allows(?string $ability): bool
    {
        if ($ability === null || trim($ability) === '') {
            return true;
        }

        $user = self::currentUser();

        return $user instanceof Authenticatable
            && method_exists($user, 'can')
            && (bool) $user->can($ability);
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
