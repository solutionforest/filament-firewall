<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Tests\Fixtures;

use Filament\Panel;
use Filament\PanelProvider;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;

final class AdminPanelProvider extends PanelProvider
{
    public function panel(Panel $panel): Panel
    {
        return $panel
            ->default()
            ->id('admin')
            ->path('admin')
            ->plugin(FilamentFirewallPlugin::make());
    }
}
