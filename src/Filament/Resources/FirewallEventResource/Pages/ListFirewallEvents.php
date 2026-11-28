<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource\Pages;

use Filament\Resources\Pages\ListRecords;
use Illuminate\Contracts\Support\Htmlable;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;

class ListFirewallEvents extends ListRecords
{
    protected static string $resource = FirewallEventResource::class;

    public function getSubheading(): string|Htmlable|null
    {
        return AuthorizesFirewall::manageNotice() ?? parent::getSubheading();
    }
}
