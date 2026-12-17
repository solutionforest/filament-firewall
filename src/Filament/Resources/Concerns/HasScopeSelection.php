<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources\Concerns;

use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Query\Builder as QueryBuilder;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;

/**
 * Shared scope handling for the firewall resources: one panel can either be locked to its own scope
 * (`scopeUsing()`) or manage several scopes picked from `scopes()` / `domains()`.
 */
trait HasScopeSelection
{
    private const string GLOBAL_FILTER_VALUE = '__global__';

    protected static function managesScopes(): bool
    {
        return FilamentFirewallPlugin::current()?->managesScopes() ?? false;
    }

    /**
     * @template TModel of \Illuminate\Database\Eloquent\Model
     *
     * @param  Builder<TModel>  $query
     * @return Builder<TModel>
     */
    protected static function applyScopeConstraint(Builder $query): Builder
    {
        $plugin = FilamentFirewallPlugin::current();

        if ($plugin !== null && $plugin->managesScopes()) {
            $scopes = $plugin->visibleScopes();

            $query->getQuery()->where(static function (QueryBuilder $q) use ($scopes): void {
                $q->whereNull('scope')->orWhereIn('scope', $scopes);
            });

            return $query;
        }

        $scope = $plugin?->resolvePanelScope();

        if ($scope !== null) {
            $query->getQuery()->where('scope', $scope);
        } else {
            $query->getQuery()->whereNull('scope');
        }

        return $query;
    }

    /**
     * Scope a new rule created from an existing record (blocked request, AI review) should get.
     */
    protected static function scopeForRecord(?string $recordScope): ?string
    {
        $plugin = FilamentFirewallPlugin::current();

        if ($plugin !== null && $plugin->managesScopes()) {
            return $recordScope;
        }

        return $plugin?->resolvePanelScope();
    }

    protected static function scopeColumn(): TextColumn
    {
        return TextColumn::make('scope')
            ->label(self::scopeFieldLabel())
            ->badge()
            ->color(static fn (?string $state): string => $state === null ? 'gray' : 'info')
            ->formatStateUsing(static fn (?string $state): string => FilamentFirewallPlugin::current()?->scopeLabel($state) ?? (string) $state)
            ->placeholder(FilamentFirewallPlugin::globalScopeLabel())
            ->visible(static fn (): bool => self::managesScopes())
            ->sortable();
    }

    protected static function scopeFilter(): SelectFilter
    {
        return SelectFilter::make('scope')
            ->label(self::scopeFieldLabel())
            ->options(static fn (): array => [self::GLOBAL_FILTER_VALUE => FilamentFirewallPlugin::globalScopeLabel()]
                + (FilamentFirewallPlugin::current()?->getScopeOptions() ?? []))
            ->query(static function (Builder $query, array $data): Builder {
                $value = $data['value'] ?? null;

                if (! is_string($value) || $value === '') {
                    return $query;
                }

                if ($value === self::GLOBAL_FILTER_VALUE) {
                    $query->getQuery()->whereNull('scope');
                } else {
                    $query->getQuery()->where('scope', $value);
                }

                return $query;
            })
            ->visible(static fn (): bool => self::managesScopes());
    }

    protected static function scopeFieldLabel(): string
    {
        $translated = trans('filament-firewall::filament-firewall.scope.label');

        return is_string($translated) && $translated !== 'filament-firewall::filament-firewall.scope.label'
            ? $translated
            : 'Applies to';
    }
}
