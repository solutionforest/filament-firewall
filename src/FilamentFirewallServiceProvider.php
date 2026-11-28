<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall;

use Illuminate\Console\Scheduling\Schedule;
use Illuminate\Contracts\Events\Dispatcher;
use Illuminate\Routing\Router;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Ai\AiResponseParser;
use SolutionForest\FilamentFirewall\Commands\AiReviewCommand;
use SolutionForest\FilamentFirewall\Commands\AiTestCommand;
use SolutionForest\FilamentFirewall\Commands\CleanupFirewallCommand;
use SolutionForest\FilamentFirewall\Commands\UnbanIpCommand;
use SolutionForest\FilamentFirewall\Listeners\HandleLoginLockedOut;
use SolutionForest\FilamentFirewall\Middleware\AllowlistFirewall;
use SolutionForest\FilamentFirewall\Middleware\ProtectWithFirewall;
use SolutionForest\FilamentFirewall\Middleware\SecurityHeaders;
use SolutionForest\FilamentFirewall\Middleware\WhitelistRangeMiddleware;
use SolutionForest\FilamentFirewall\Services\AiReviewService;
use SolutionForest\FilamentFirewall\Services\AutoBanService;
use SolutionForest\FilamentFirewall\Services\FirewallEvaluator;
use SolutionForest\FilamentFirewall\Services\ProbeDetector;
use SolutionForest\FilamentFirewall\Services\RuleRepository;
use Spatie\LaravelPackageTools\Commands\InstallCommand;
use Spatie\LaravelPackageTools\Package;
use Spatie\LaravelPackageTools\PackageServiceProvider;

class FilamentFirewallServiceProvider extends PackageServiceProvider
{
    public static string $name = 'filament-firewall';

    public function configurePackage(Package $package): void
    {
        $package->name(static::$name)
            ->hasTranslations()
            ->hasConfigFile()
            ->hasMigrations([
                'create_filament_firewall_rules_table',
                'create_filament_firewall_events_table',
                'create_filament_firewall_ai_reviews_table',
                // Must stay last: imports v4.x `firewall_ips` rows into the v5 rules table (idempotent, no-op on fresh installs).
                'import_v4_firewall_ips_into_filament_firewall_rules',
            ])
            ->runsMigrations()
            ->hasCommands([
                CleanupFirewallCommand::class,
                UnbanIpCommand::class,
                AiReviewCommand::class,
                AiTestCommand::class,
            ])
            ->hasInstallCommand(static function (InstallCommand $command): void {
                $command
                    ->publishConfigFile()
                    ->publishMigrations()
                    ->askToRunMigrations()
                    ->askToStarRepoOnGitHub('solutionforest/filament-firewall');
            });
    }

    public function packageRegistered(): void
    {
        // All core services are stateless (reading live config & Laravel Cache per call), so singletons are Octane-safe.
        $this->app->singleton(RuleRepository::class);
        $this->app->singleton(ProbeDetector::class);
        $this->app->singleton(AutoBanService::class);
        $this->app->singleton(FirewallEvaluator::class);
        $this->app->singleton(FilamentFirewall::class);
        $this->app->singleton(AiManager::class);
        $this->app->singleton(AiResponseParser::class);
        $this->app->singleton(AiReviewService::class);
    }

    public function packageBooted(): void
    {
        /** @var Router $router */
        $router = $this->app->make('router');
        $router->aliasMiddleware('filament-firewall.protect', ProtectWithFirewall::class);
        $router->aliasMiddleware('filament-firewall.allowlist', AllowlistFirewall::class);
        $router->aliasMiddleware('filament-firewall.whitelist', WhitelistRangeMiddleware::class);
        $router->aliasMiddleware('filament-firewall.headers', SecurityHeaders::class);

        // Optional soft bridge to solution-forest/filament-loginguard (no hard Composer dependency).
        $loginLockedOutClass = 'SolutionForest\\FilamentLoginGuard\\Events\\LoginLockedOut';
        if (class_exists($loginLockedOutClass)) {
            $this->app->make(Dispatcher::class)->listen($loginLockedOutClass, HandleLoginLockedOut::class);
        }

        $this->callAfterResolving(Schedule::class, static function (Schedule $schedule): void {
            if ((bool) config('filament-firewall.maintenance.cleanup.enabled', true)) {
                $rawCron = config('filament-firewall.maintenance.cleanup.expression', '0 3 * * *');
                $cron = is_string($rawCron) && trim($rawCron) !== '' ? trim($rawCron) : '0 3 * * *';
                $schedule->command('filament-firewall:cleanup')
                    ->cron($cron)
                    ->withoutOverlapping();
            }

            // Optional AI review: scheduled only when explicitly enabled.
            $rawAiCron = config('filament-firewall.ai.review.schedule', '*/15 * * * *');

            if ((bool) config('filament-firewall.ai.enabled', false) && is_string($rawAiCron) && trim($rawAiCron) !== '') {
                $schedule->command('filament-firewall:ai-review')
                    ->cron(trim($rawAiCron))
                    ->withoutOverlapping()
                    ->runInBackground();
            }
        });
    }
}
