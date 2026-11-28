<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource\Pages;

use Filament\Actions\CreateAction;
use Filament\Resources\Pages\ManageRecords;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;

class ManageFirewallRules extends ManageRecords
{
    protected static string $resource = FirewallRuleResource::class;

    protected function getHeaderActions(): array
    {
        return [
            CreateAction::make()
                ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                ->mutateDataUsing(static function (array $data): array {
                    $data['scope'] = FilamentFirewallPlugin::current()?->resolvePanelScope();
                    $data['source'] = FirewallRule::SOURCE_MANUAL;
                    $actorId = auth()->id();
                    $data['created_by'] = is_int($actorId) ? $actorId : (is_numeric($actorId) ? (int) $actorId : null);

                    return $data;
                }),
        ];
    }
}
