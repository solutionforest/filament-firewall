<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource\Pages;

use Filament\Actions\CreateAction;
use Filament\Resources\Pages\ManageRecords;
use Illuminate\Contracts\Support\Htmlable;
use Illuminate\Validation\ValidationException;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;

class ManageFirewallRules extends ManageRecords
{
    protected static string $resource = FirewallRuleResource::class;

    public function getSubheading(): string|Htmlable|null
    {
        return AuthorizesFirewall::manageNotice() ?? parent::getSubheading();
    }

    protected function getHeaderActions(): array
    {
        return [
            CreateAction::make()
                ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                ->mutateDataUsing(static function (array $data): array {
                    $plugin = FilamentFirewallPlugin::current();
                    $data['scope'] = $plugin !== null && $plugin->managesScopes()
                        ? self::allowedScope($plugin, $data['scope'] ?? null)
                        : $plugin?->resolvePanelScope();
                    $data['source'] = FirewallRule::SOURCE_MANUAL;
                    $actorId = auth()->id();
                    $data['created_by'] = is_int($actorId) ? $actorId : (is_numeric($actorId) ? (int) $actorId : null);

                    return $data;
                }),
        ];
    }

    /**
     * Only scopes this panel manages are accepted; never silently widen an unknown scope to a global rule.
     */
    public static function allowedScope(FilamentFirewallPlugin $plugin, mixed $scope): ?string
    {
        if (! is_string($scope) || trim($scope) === '') {
            return null;
        }

        if (! in_array(trim($scope), $plugin->visibleScopes(), true)) {
            throw ValidationException::withMessages(['scope' => 'The selected scope is invalid.']);
        }

        return trim($scope);
    }
}
