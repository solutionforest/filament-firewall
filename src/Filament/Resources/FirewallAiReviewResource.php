<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources;

use BackedEnum;
use Carbon\CarbonInterval;
use Filament\Actions\Action;
use Filament\Actions\BulkAction;
use Filament\Actions\ViewAction;
use Filament\Forms\Components\Select;
use Filament\Infolists\Components\TextEntry;
use Filament\Notifications\Notification;
use Filament\Resources\Resource;
use Filament\Schemas\Schema;
use Filament\Support\Icons\Heroicon;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Collection;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Enums\AiReviewStatus;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource\Pages\ListFirewallAiReviews;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Services\AiReviewDecisions;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;
use UnitEnum;

/**
 * Admin queue of AI verdicts on blocked traffic and visitor unblock appeals.
 */
class FirewallAiReviewResource extends Resource
{
    protected static ?string $model = FirewallAiReview::class;

    protected static bool $isScopedToTenant = false;

    protected static string|BackedEnum|null $navigationIcon = Heroicon::OutlinedSparkles;

    protected static ?string $slug = 'firewall-ai-reviews';

    public static function canAccess(): bool
    {
        $plugin = FilamentFirewallPlugin::current();

        if ($plugin !== null && ! $plugin->hasAiReviewsResource()) {
            return false;
        }

        return app(AiManager::class)->enabled() && AuthorizesFirewall::canView();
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
        $key = 'filament-firewall::filament-firewall.ai_reviews.navigation_label';
        $translated = trans($key);

        return is_string($translated) && $translated !== $key ? $translated : 'AI Review';
    }

    public static function getModelLabel(): string
    {
        return 'AI Review';
    }

    public static function getPluralModelLabel(): string
    {
        return 'AI Reviews';
    }

    public static function getNavigationGroup(): string|UnitEnum|null
    {
        return FilamentFirewallPlugin::current()?->getNavigationGroup()
            ?? (is_string(config('filament-firewall.navigation.group')) ? config('filament-firewall.navigation.group') : null);
    }

    public static function getNavigationSort(): ?int
    {
        return FilamentFirewallPlugin::current()?->getAiReviewsNavigationSort() ?? 92;
    }

    public static function getNavigationBadge(): ?string
    {
        $pending = static::getEloquentQuery()->needsReview()->count();

        return $pending > 0 ? (string) $pending : null;
    }

    public static function getNavigationBadgeColor(): string
    {
        return 'warning';
    }

    public static function verdictLabel(FirewallAiReview $record): string
    {
        if ($record->model === null) {
            return 'Awaiting AI';
        }

        $label = sprintf('%s %d%%', $record->verdict->label(), $record->confidence);
        $agreement = $record->agreementLabel();

        return $agreement !== null ? $label.' · '.$agreement : $label;
    }

    public static function infolist(Schema $schema): Schema
    {
        return $schema->components([
            TextEntry::make('ip')->label('IP address'),
            TextEntry::make('subject')->label('Subject (ban scope)'),
            TextEntry::make('verdict')
                ->label('AI verdict')
                ->badge()
                ->formatStateUsing(static fn (FirewallAiReview $record): string => static::verdictLabel($record))
                ->color(static fn (FirewallAiReview $record): string => $record->model === null ? 'gray' : $record->verdict->color()),
            TextEntry::make('status')
                ->badge()
                ->formatStateUsing(static fn (AiReviewStatus $state): string => $state->label())
                ->color(static fn (AiReviewStatus $state): string => $state->color()),
            TextEntry::make('summary')->columnSpanFull(),
            TextEntry::make('evidence')
                ->listWithLineBreaks()
                ->bulleted()
                ->placeholder('No evidence given.')
                ->columnSpanFull(),
            TextEntry::make('votes')
                ->label('Model votes')
                ->state(static fn (FirewallAiReview $record): array => array_map(
                    static fn (array $vote): string => sprintf('%s: %s %d%%: %s', $vote['model'], ucfirst($vote['verdict']), $vote['confidence'], $vote['summary']),
                    $record->votes ?? [],
                ))
                ->listWithLineBreaks()
                ->bulleted()
                ->visible(static fn (FirewallAiReview $record): bool => $record->votes !== null && $record->votes !== [])
                ->columnSpanFull(),
            TextEntry::make('message')
                ->label('Appeal message')
                ->visible(static fn (FirewallAiReview $record): bool => $record->kind === FirewallAiReview::KIND_APPEAL)
                ->columnSpanFull(),
            TextEntry::make('contact')
                ->label('Contact')
                ->placeholder('None given')
                ->visible(static fn (FirewallAiReview $record): bool => $record->kind === FirewallAiReview::KIND_APPEAL),
            TextEntry::make('event_count')->label('Blocked requests'),
            TextEntry::make('first_seen_at')->label('First seen')->dateTime()->placeholder('-'),
            TextEntry::make('last_seen_at')->label('Last seen')->dateTime()->placeholder('-'),
            TextEntry::make('model')->label('Model')->placeholder('-'),
            TextEntry::make('reviewed_at')->label('Decided at')->dateTime()->placeholder('-'),
        ])->columns(2);
    }

    public static function table(Table $table): Table
    {
        return $table
            ->columns([
                TextColumn::make('ip')
                    ->label('IP Address')
                    ->description(static fn (FirewallAiReview $record): ?string => $record->subject !== $record->ip ? $record->subject : null)
                    ->searchable(['ip', 'subject']),

                TextColumn::make('kind')
                    ->label('Type')
                    ->badge()
                    ->formatStateUsing(static fn (string $state): string => $state === FirewallAiReview::KIND_APPEAL ? 'Appeal' : 'Traffic')
                    ->color(static fn (string $state): string => $state === FirewallAiReview::KIND_APPEAL ? 'info' : 'gray'),

                TextColumn::make('verdict')
                    ->label('AI verdict')
                    ->badge()
                    ->formatStateUsing(static fn (FirewallAiReview $record): string => static::verdictLabel($record))
                    ->color(static fn (FirewallAiReview $record): string => $record->model === null ? 'gray' : $record->verdict->color())
                    ->sortable(['confidence']),

                TextColumn::make('summary')
                    ->label('AI summary')
                    ->wrap()
                    ->limit(160),

                TextColumn::make('event_count')
                    ->label('Blocked')
                    ->numeric()
                    ->sortable(),

                TextColumn::make('status')
                    ->badge()
                    ->formatStateUsing(static fn (AiReviewStatus $state): string => $state->label())
                    ->color(static fn (AiReviewStatus $state): string => $state->color()),

                TextColumn::make('created_at')
                    ->label('Reviewed')
                    ->since()
                    ->sortable(),
            ])
            ->defaultSort('id', 'desc')
            ->filters([
                SelectFilter::make('status')
                    ->multiple()
                    ->options(collect(AiReviewStatus::cases())->mapWithKeys(static fn (AiReviewStatus $status): array => [$status->value => $status->label()])->all())
                    // Human in the loop: by default show everything that still needs a decision.
                    ->default(array_map(static fn (AiReviewStatus $status): string => $status->value, AiReviewStatus::needsReview())),
                SelectFilter::make('verdict')
                    ->options(collect(AiVerdict::cases())->mapWithKeys(static fn (AiVerdict $verdict): array => [$verdict->value => $verdict->label()])->all()),
                SelectFilter::make('kind')
                    ->label('Type')
                    ->options([
                        FirewallAiReview::KIND_TRAFFIC => 'Traffic',
                        FirewallAiReview::KIND_APPEAL => 'Appeal',
                    ]),
            ])
            ->recordActions([
                ViewAction::make()->label('Evidence'),
                Action::make('confirm')
                    ->label('Confirm ban')
                    ->icon(Heroicon::OutlinedHandThumbUp)
                    ->color('danger')
                    ->tooltip('Agree with the AI: keep the temporary ban as it is.')
                    ->visible(static fn (FirewallAiReview $record): bool => AuthorizesFirewall::canManage() && $record->status === AiReviewStatus::AutoBanned)
                    ->action(static function (FirewallAiReview $record): void {
                        app(AiReviewDecisions::class)->confirm($record, static::actorId());
                        Notification::make()->success()->title("Confirmed the ban on {$record->subject}")->send();
                    }),
                Action::make('ban')
                    ->label(static fn (FirewallAiReview $record): string => match ($record->status) {
                        AiReviewStatus::AwaitingApproval => 'Approve ban',
                        AiReviewStatus::AutoBanned => 'Change ban',
                        default => 'Ban',
                    })
                    ->icon(Heroicon::OutlinedNoSymbol)
                    ->color('danger')
                    ->modalHeading(static fn (FirewallAiReview $record): string => "Ban {$record->subject}")
                    ->schema([static::durationField()])
                    ->visible(static fn (FirewallAiReview $record): bool => AuthorizesFirewall::canManage() && $record->status !== AiReviewStatus::Banned)
                    ->action(static function (FirewallAiReview $record, array $data): void {
                        $decisions = app(AiReviewDecisions::class);

                        if ($decisions->wouldLockOut($record)) {
                            Notification::make()->danger()->title('Refused self-lockout')->body('Cannot ban your own current IP address.')->send();

                            return;
                        }

                        $decisions->ban($record, static::actorId(), static::durationMinutes($data['duration'] ?? null));
                        Notification::make()->success()->title("Banned {$record->subject}")->send();
                    }),
                Action::make('unblock')
                    ->label('Unblock')
                    ->icon(Heroicon::OutlinedLockOpen)
                    ->color('success')
                    ->requiresConfirmation()
                    ->modalDescription(static fn (FirewallAiReview $record): string => "Lift the ban on {$record->subject} without allowlisting it. It can be blocked again later.")
                    ->visible(static fn (FirewallAiReview $record): bool => AuthorizesFirewall::canManage() && in_array($record->status, [AiReviewStatus::AutoBanned, AiReviewStatus::Banned], true))
                    ->action(static function (FirewallAiReview $record): void {
                        app(AiReviewDecisions::class)->unblock($record, static::actorId());
                        Notification::make()->success()->title("Unblocked {$record->subject}")->send();
                    }),
                Action::make('allow')
                    ->label(static fn (FirewallAiReview $record): string => $record->kind === FirewallAiReview::KIND_APPEAL ? 'Approve' : 'Allow')
                    ->icon(Heroicon::OutlinedCheckCircle)
                    ->color('success')
                    ->requiresConfirmation()
                    ->modalDescription(static fn (FirewallAiReview $record): string => "Allowlist {$record->ip} permanently and lift any ban on it.")
                    ->visible(static fn (FirewallAiReview $record): bool => AuthorizesFirewall::canManage() && $record->status !== AiReviewStatus::Allowed)
                    ->action(static function (FirewallAiReview $record): void {
                        app(AiReviewDecisions::class)->allow($record, static::actorId());
                        Notification::make()->success()->title("Allowed {$record->ip}")->send();
                    }),
                Action::make('dismiss')
                    ->label(static fn (FirewallAiReview $record): string => match (true) {
                        $record->kind === FirewallAiReview::KIND_APPEAL => 'Reject',
                        $record->status === AiReviewStatus::AwaitingApproval => 'Reject ban',
                        default => 'Dismiss',
                    })
                    ->icon(Heroicon::OutlinedXMark)
                    ->color('gray')
                    ->visible(static fn (FirewallAiReview $record): bool => AuthorizesFirewall::canManage() && in_array($record->status, [AiReviewStatus::Pending, AiReviewStatus::AwaitingApproval], true))
                    ->action(static function (FirewallAiReview $record): void {
                        app(AiReviewDecisions::class)->dismiss($record, static::actorId());
                    }),
            ])
            ->toolbarActions([
                BulkAction::make('confirmSelected')
                    ->label('Confirm selected auto-bans')
                    ->icon(Heroicon::OutlinedHandThumbUp)
                    ->color('danger')
                    ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                    ->action(static function (Collection $records): void {
                        $decisions = app(AiReviewDecisions::class);

                        foreach ($records as $record) {
                            if ($record instanceof FirewallAiReview && $record->status === AiReviewStatus::AutoBanned) {
                                $decisions->confirm($record, static::actorId());
                            }
                        }
                    })
                    ->deselectRecordsAfterCompletion(),
                BulkAction::make('banSelected')
                    ->label('Ban / approve selected')
                    ->icon(Heroicon::OutlinedNoSymbol)
                    ->color('danger')
                    ->schema([static::durationField()])
                    ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                    ->action(static function (Collection $records, array $data): void {
                        $decisions = app(AiReviewDecisions::class);
                        $skipped = 0;

                        foreach ($records as $record) {
                            if (! $record instanceof FirewallAiReview) {
                                continue;
                            }

                            if ($decisions->wouldLockOut($record)) {
                                $skipped++;

                                continue;
                            }

                            $decisions->ban($record, static::actorId(), static::durationMinutes($data['duration'] ?? null));
                        }

                        if ($skipped > 0) {
                            Notification::make()->warning()->title('Refused self-lockout')->body("Skipped {$skipped} subject(s) matching your current IP address.")->send();
                        }
                    })
                    ->deselectRecordsAfterCompletion(),
                BulkAction::make('dismissSelected')
                    ->label('Dismiss / reject selected')
                    ->icon(Heroicon::OutlinedXMark)
                    ->color('gray')
                    ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                    ->action(static function (Collection $records): void {
                        $decisions = app(AiReviewDecisions::class);

                        foreach ($records as $record) {
                            if ($record instanceof FirewallAiReview) {
                                $decisions->dismiss($record, static::actorId());
                            }
                        }
                    })
                    ->deselectRecordsAfterCompletion(),
            ]);
    }

    /**
     * @return Builder<FirewallAiReview>
     */
    public static function getEloquentQuery(): Builder
    {
        /** @var Builder<FirewallAiReview> $query */
        $query = parent::getEloquentQuery();

        $scope = FilamentFirewallPlugin::current()?->resolvePanelScope();

        if ($scope !== null) {
            $query->where('scope', $scope);
        } else {
            $query->whereNull('scope');
        }

        return $query;
    }

    public static function getPages(): array
    {
        return [
            'index' => ListFirewallAiReviews::route('/'),
        ];
    }

    protected static function durationField(): Select
    {
        $aiMinutes = config('filament-firewall.ai.auto_ban.duration_minutes', 1440);
        $aiMinutes = max(1, is_numeric($aiMinutes) ? (int) $aiMinutes : 1440);

        return Select::make('duration')
            ->label('Ban for')
            ->options([
                (string) $aiMinutes => sprintf('%s (AI default)', CarbonInterval::minutes($aiMinutes)->cascade()->forHumans()),
                '10080' => '7 days',
                '43200' => '30 days',
                'permanent' => 'Permanent (manual Deny rule)',
            ])
            ->default((string) $aiMinutes)
            ->required();
    }

    protected static function durationMinutes(mixed $value): ?int
    {
        return is_numeric($value) ? max(1, (int) $value) : null;
    }

    protected static function actorId(): ?int
    {
        $actorId = auth()->id();

        return is_int($actorId) ? $actorId : (is_numeric($actorId) ? (int) $actorId : null);
    }
}
