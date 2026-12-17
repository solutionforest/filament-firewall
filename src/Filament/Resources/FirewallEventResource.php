<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources;

use BackedEnum;
use Filament\Actions\Action;
use Filament\Notifications\Notification;
use Filament\Resources\Resource;
use Filament\Support\Icons\Heroicon;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use SolutionForest\FilamentFirewall\Ai\AiException;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Filament\Resources\Concerns\HasScopeSelection;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallEventResource\Pages\ListFirewallEvents;
use SolutionForest\FilamentFirewall\FilamentFirewall;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Services\AiReviewService;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;
use UnitEnum;

class FirewallEventResource extends Resource
{
    use HasScopeSelection;

    protected static ?string $model = FirewallEvent::class;

    protected static bool $isScopedToTenant = false;

    protected static string|BackedEnum|null $navigationIcon = Heroicon::OutlinedShieldExclamation;

    protected static ?string $slug = 'firewall-events';

    public static function canAccess(): bool
    {
        $plugin = FilamentFirewallPlugin::current();

        if ($plugin !== null && ! $plugin->hasEventsResource()) {
            return false;
        }

        return AuthorizesFirewall::canView();
    }

    public static function canCreate(): bool
    {
        return false;
    }

    public static function canEdit(Model $record): bool
    {
        return false;
    }

    public static function canDelete(Model $record): bool
    {
        return false;
    }

    public static function getNavigationLabel(): string
    {
        $translated = trans('filament-firewall::filament-firewall.events.navigation_label');

        return is_string($translated) && $translated !== 'filament-firewall::filament-firewall.events.navigation_label'
            ? $translated
            : 'Blocked Requests';
    }

    public static function getModelLabel(): string
    {
        return 'Blocked Request';
    }

    public static function getPluralModelLabel(): string
    {
        return 'Blocked Requests';
    }

    public static function getNavigationGroup(): string|UnitEnum|null
    {
        return FilamentFirewallPlugin::current()?->getNavigationGroup()
            ?? (is_string(config('filament-firewall.navigation.group')) ? config('filament-firewall.navigation.group') : null);
    }

    public static function getNavigationSort(): ?int
    {
        return FilamentFirewallPlugin::current()?->getEventsNavigationSort() ?? 91;
    }

    public static function table(Table $table): Table
    {
        return $table
            ->columns([
                TextColumn::make('ip')
                    ->label('IP Address')
                    ->searchable()
                    ->sortable(),

                self::scopeColumn(),

                TextColumn::make('reason')
                    ->label('Reason')
                    ->badge()
                    ->color(static fn (string $state): string => match ($state) {
                        FirewallEvent::REASON_AUTO_BAN, FirewallEvent::REASON_DENY_RULE => 'danger',
                        FirewallEvent::REASON_PROBE, FirewallEvent::REASON_RATE_LIMIT => 'warning',
                        default => 'gray',
                    })
                    ->sortable(),

                TextColumn::make('status_code')
                    ->label('HTTP')
                    ->badge()
                    ->color('gray')
                    ->sortable(),

                TextColumn::make('method')
                    ->label('Method'),

                TextColumn::make('path')
                    ->label('Path')
                    ->searchable()
                    ->limit(60),

                TextColumn::make('created_at')
                    ->label('Blocked At')
                    ->dateTime()
                    ->sortable(),
            ])
            ->defaultSort('id', 'desc')
            ->filters([
                self::scopeFilter(),
                SelectFilter::make('reason')
                    ->options([
                        FirewallEvent::REASON_DENY_RULE => 'Deny rule',
                        FirewallEvent::REASON_NOT_ALLOWLISTED => 'Not allowlisted',
                        FirewallEvent::REASON_PROBE => 'Attack probe',
                        FirewallEvent::REASON_AUTO_BAN => 'Auto-ban',
                        FirewallEvent::REASON_RATE_LIMIT => 'Rate limit',
                        FirewallEvent::REASON_LOGIN_LOCKOUT => 'Login lockout',
                    ]),
            ])
            ->recordActions([
                Action::make('askAi')
                    ->label('Ask AI')
                    ->icon(Heroicon::OutlinedSparkles)
                    ->color('info')
                    ->visible(static fn (): bool => app(AiManager::class)->enabled() && AuthorizesFirewall::canManage())
                    ->action(static function (FirewallEvent $record): void {
                        try {
                            $review = app(AiReviewService::class)->reviewSubject($record->ip, $record->scope);
                        } catch (AiException $exception) {
                            Notification::make()->danger()->title('AI review failed')->body($exception->getMessage())->send();

                            return;
                        }

                        Notification::make()
                            ->title(sprintf('AI: %s %d%%', $review->verdict->label(), $review->confidence).($review->agreementLabel() !== null ? ' · '.$review->agreementLabel() : ''))
                            ->body($review->summary.' Saved to AI Review.')
                            ->color($review->verdict->color())
                            ->persistent()
                            ->send();
                    }),
                Action::make('banIp')
                    ->label('Ban IP')
                    ->icon(Heroicon::OutlinedNoSymbol)
                    ->color('danger')
                    ->requiresConfirmation()
                    ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                    ->action(static function (FirewallEvent $record): void {
                        $scope = self::scopeForRecord($record->scope);
                        $affectsAdmin = FilamentFirewallPlugin::current()?->scopeAffectsCurrentRequest($scope) ?? true;

                        if ($affectsAdmin && app(FilamentFirewall::class)->wouldLockOutCurrentRequest($record->ip, null, $scope)) {
                            Notification::make()
                                ->danger()
                                ->title('Refused self-lockout')
                                ->body('Cannot ban your own current IP address.')
                                ->send();

                            return;
                        }

                        $actorId = auth()->id();
                        FirewallRule::query()->create([
                            'scope' => $scope,
                            'ip' => $record->ip,
                            'action' => RuleAction::Deny,
                            'source' => FirewallRule::SOURCE_MANUAL,
                            'reason' => sprintf('Banned from blocked request (%s %s)', $record->method, mb_substr($record->path, 0, 120)),
                            'created_by' => is_int($actorId) ? $actorId : (is_numeric($actorId) ? (int) $actorId : null),
                        ]);

                        Notification::make()
                            ->success()
                            ->title("Banned {$record->ip}")
                            ->send();
                    }),
                Action::make('allowIp')
                    ->label('Allow IP')
                    ->icon(Heroicon::OutlinedCheckCircle)
                    ->color('success')
                    ->requiresConfirmation()
                    ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                    ->action(static function (FirewallEvent $record): void {
                        $scope = self::scopeForRecord($record->scope);
                        $actorId = auth()->id();

                        FirewallRule::query()->create([
                            'scope' => $scope,
                            'ip' => $record->ip,
                            'action' => RuleAction::Allow,
                            'source' => FirewallRule::SOURCE_MANUAL,
                            'reason' => 'Allowlisted from blocked requests log',
                            'created_by' => is_int($actorId) ? $actorId : (is_numeric($actorId) ? (int) $actorId : null),
                        ]);

                        app(FilamentFirewall::class)->unban($record->ip, $scope);

                        Notification::make()
                            ->success()
                            ->title("Allowlisted {$record->ip}")
                            ->send();
                    }),
            ]);
    }

    /**
     * @return Builder<FirewallEvent>
     */
    public static function getEloquentQuery(): Builder
    {
        /** @var Builder<FirewallEvent> $query */
        $query = parent::getEloquentQuery();

        return self::applyScopeConstraint($query);
    }

    public static function getPages(): array
    {
        return [
            'index' => ListFirewallEvents::route('/'),
        ];
    }
}
