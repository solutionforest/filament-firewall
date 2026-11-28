<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource\Pages;

use Filament\Resources\Pages\ListRecords;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource;

class ListFirewallEvents extends ListRecords
{
    protected static string $resource = FirewallEventResource::class;
}
