<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources;

use BackedEnum;
use Closure;
use Filament\Actions\Action;
use Filament\Actions\DeleteAction;
use Filament\Actions\DeleteBulkAction;
use Filament\Actions\EditAction;
use Filament\Actions\ForceDeleteAction;
use Filament\Actions\ForceDeleteBulkAction;
use Filament\Actions\RestoreAction;
use Filament\Actions\RestoreBulkAction;
use Filament\Forms\Components\DateTimePicker;
use Filament\Forms\Components\Radio;
use Filament\Forms\Components\Select;
use Filament\Forms\Components\TextInput;
use Filament\Notifications\Notification;
use Filament\Resources\Resource;
use Filament\Schemas\Components\Utilities\Get;
use Filament\Schemas\Components\Utilities\Set;
use Filament\Schemas\Schema;
use Filament\Support\Icons\Heroicon;
use Filament\Tables\Columns\TextColumn;
use Filament\Tables\Filters\SelectFilter;
use Filament\Tables\Filters\TrashedFilter;
use Filament\Tables\Table;
use Illuminate\Database\Eloquent\Builder;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\SoftDeletingScope;
use Illuminate\Support\Carbon;
use SolutionForest\FilamentFirewall\Enums\FirewallMode;
use SolutionForest\FilamentFirewall\Enums\RuleAction;
use SolutionForest\FilamentFirewall\Filament\Resources\Concerns\HasScopeSelection;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallRuleResource\Pages\ManageFirewallRules;
use SolutionForest\FilamentFirewall\FilamentFirewall;
use SolutionForest\FilamentFirewall\FilamentFirewallPlugin;
use SolutionForest\FilamentFirewall\Models\FirewallRule;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;
use SolutionForest\FilamentFirewall\Support\IpAddress;
use UnitEnum;

class FirewallRuleResource extends Resource
{
    use HasScopeSelection;

    protected static ?string $model = FirewallRule::class;

    // Generic library model uses explicit `scope` column via plugin callback rather than a fixed tenant relationship.
    protected static bool $isScopedToTenant = false;

    protected static string|BackedEnum|null $navigationIcon = Heroicon::OutlinedShieldCheck;

    protected static ?string $slug = 'firewall-rules';

    public static function canAccess(): bool
    {
        $plugin = FilamentFirewallPlugin::current();

        if ($plugin !== null && ! $plugin->hasRulesResource()) {
            return false;
        }

        return AuthorizesFirewall::canView();
    }

    public static function canCreate(): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function canEdit(Model $record): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function canDelete(Model $record): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function canDeleteAny(): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function canForceDelete(Model $record): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function canForceDeleteAny(): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function canRestore(Model $record): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function canRestoreAny(): bool
    {
        return AuthorizesFirewall::canManage();
    }

    public static function getNavigationLabel(): string
    {
        return self::trans('filament-firewall::filament-firewall.rules.navigation_label', 'Firewall Rules');
    }

    public static function getModelLabel(): string
    {
        return self::trans('filament-firewall::filament-firewall.rules.label', 'Firewall Rule');
    }

    public static function getPluralModelLabel(): string
    {
        return self::trans('filament-firewall::filament-firewall.rules.plural_label', 'Firewall Rules');
    }

    public static function getNavigationGroup(): string|UnitEnum|null
    {
        return FilamentFirewallPlugin::current()?->getNavigationGroup()
            ?? (is_string(config('filament-firewall.navigation.group')) ? config('filament-firewall.navigation.group') : null);
    }

    public static function getNavigationSort(): ?int
    {
        return FilamentFirewallPlugin::current()?->getRulesNavigationSort() ?? 90;
    }

    public static function form(Schema $schema): Schema
    {
        return $schema
            ->components([
                Select::make('scope')
                    ->label(self::scopeFieldLabel())
                    ->options(static fn (): array => FilamentFirewallPlugin::current()?->getScopeOptions() ?? [])
                    ->placeholder(FilamentFirewallPlugin::globalScopeLabel())
                    ->default(static fn (): ?string => FilamentFirewallPlugin::current()?->defaultFormScope())
                    ->helperText('Leave empty to apply the rule everywhere.')
                    ->visible(static fn (): bool => self::managesScopes()),

                TextInput::make('ip')
                    ->label(self::trans('filament-firewall::filament-firewall.form.field.ip', 'IP Address (IPv4 or IPv6)'))
                    ->default(static fn (): string => IpAddress::fromRequest())
                    ->rules([
                        'ip',
                        static fn (Get $get, ?Model $record): Closure => static function (string $attribute, mixed $value, Closure $fail) use ($get, $record): void {
                            if (! is_string($value) || ! IpAddress::isValid($value)) {
                                return;
                            }

                            $rawAction = $get('action');
                            $action = $rawAction instanceof RuleAction
                                ? $rawAction->value
                                : (is_string($rawAction) ? $rawAction : RuleAction::Deny->value);

                            $rawPrefix = $get('prefix_size');
                            $prefix = is_numeric($rawPrefix) ? (int) $rawPrefix : null;

                            // Editing an Allow rule on an Allowlist-protected panel must not drop the admin's own access.
                            if ($record instanceof FirewallRule && $record->exists) {
                                $replacement = null;

                                if ($action === RuleAction::Allow->value && ! self::stateIsExpired($get('expires_at')) && self::selectedScopeAffectsCurrentRequest($get)) {
                                    try {
                                        $replacement = IpAddress::formatCidr($value, $prefix);
                                    } catch (\InvalidArgumentException) {
                                        $replacement = null;
                                    }
                                }

                                if (self::wouldLockOutByChanging([$record], $replacement)) {
                                    $fail(self::allowLockoutMessage());

                                    return;
                                }
                            }

                            if ($action !== RuleAction::Deny->value) {
                                return;
                            }

                            if (! self::selectedScopeAffectsCurrentRequest($get)) {
                                return;
                            }

                            $plugin = FilamentFirewallPlugin::current();
                            $scope = $plugin !== null && $plugin->managesScopes() ? $plugin->resolveFirewallScope() : $plugin?->resolvePanelScope();

                            if (app(FilamentFirewall::class)->wouldLockOutCurrentRequest($value, $prefix, $scope)) {
                                $fail(self::trans(
                                    'filament-firewall::filament-firewall.validation.self_lockout',
                                    'This deny rule matches your current IP address and would lock you out.',
                                ));
                            }
                        },
                    ])
                    ->suffixAction(
                        Action::make('fillMyIp')
                            ->label(self::trans('filament-firewall::filament-firewall.action.fillMyIp', 'Fill my IP'))
                            ->icon(Heroicon::OutlinedCursorArrowRays)
                            ->action(static fn (Set $set): mixed => $set('ip', IpAddress::fromRequest())),
                    )
                    ->required(),

                TextInput::make('prefix_size')
                    ->label(self::trans('filament-firewall::filament-firewall.form.field.prefix_size', 'CIDR Prefix Size'))
                    ->numeric()
                    ->minValue(0)
                    ->maxValue(128)
                    ->prefix('/')
                    ->helperText('Optional. 0–32 for IPv4, 0–128 for IPv6.')
                    ->rules([
                        static fn (Get $get): Closure => static function (string $attribute, mixed $value, Closure $fail) use ($get): void {
                            if ($value === null || $value === '') {
                                return;
                            }

                            if (! is_numeric($value)) {
                                return;
                            }

                            $rawIp = $get('ip');

                            if (! is_string($rawIp) || ! IpAddress::isValid($rawIp)) {
                                return;
                            }

                            $max = IpAddress::maxPrefixLength($rawIp);

                            if ((int) $value > $max) {
                                $fail(sprintf('Prefix size cannot exceed /%d for this IP address.', $max));
                            }
                        },
                    ]),

                Radio::make('action')
                    ->label(self::trans('filament-firewall::filament-firewall.form.field.action', 'Action'))
                    ->options([
                        RuleAction::Allow->value => RuleAction::Allow->label(),
                        RuleAction::Deny->value => RuleAction::Deny->label(),
                    ])
                    ->default(RuleAction::Deny->value)
                    ->required(),

                TextInput::make('reason')
                    ->label(self::trans('filament-firewall::filament-firewall.form.field.reason', 'Reason / Notes'))
                    ->maxLength(255),

                DateTimePicker::make('expires_at')
                    ->label(self::trans('filament-firewall::filament-firewall.form.field.expires_at', 'Expires At'))
                    ->helperText('Leave empty for a permanent rule.'),
            ])
            ->columns(1);
    }

    public static function table(Table $table): Table
    {
        return $table
            ->columns([
                TextColumn::make('ip')
                    ->label(self::trans('filament-firewall::filament-firewall.table.column.ip', 'IP / CIDR'))
                    ->formatStateUsing(static fn (FirewallRule $record): string => $record->displayCidr())
                    ->searchable()
                    ->sortable(),

                self::scopeColumn(),

                TextColumn::make('action')
                    ->label(self::trans('filament-firewall::filament-firewall.table.column.action', 'Action'))
                    ->badge()
                    ->formatStateUsing(static fn (RuleAction|string $state): string => $state instanceof RuleAction ? $state->label() : ucfirst($state))
                    ->color(static fn (RuleAction|string $state): string => $state instanceof RuleAction ? $state->color() : ($state === 'allow' ? 'success' : 'danger'))
                    ->sortable(),

                TextColumn::make('source')
                    ->label(self::trans('filament-firewall::filament-firewall.table.column.source', 'Source'))
                    ->badge()
                    ->color('gray')
                    ->sortable(),

                TextColumn::make('reason')
                    ->label(self::trans('filament-firewall::filament-firewall.table.column.reason', 'Reason'))
                    ->placeholder('—')
                    ->limit(50),

                TextColumn::make('expires_at')
                    ->label(self::trans('filament-firewall::filament-firewall.table.column.expires_at', 'Expires'))
                    ->dateTime()
                    ->placeholder('Permanent')
                    ->sortable(),

                TextColumn::make('created_at')
                    ->label(self::trans('filament-firewall::filament-firewall.table.column.created_at', 'Created'))
                    ->dateTime()
                    ->sortable()
                    ->toggleable(isToggledHiddenByDefault: true),
            ])
            ->defaultSort('id', 'desc')
            ->filters([
                self::scopeFilter(),
                SelectFilter::make('action')
                    ->options([
                        RuleAction::Allow->value => RuleAction::Allow->label(),
                        RuleAction::Deny->value => RuleAction::Deny->label(),
                    ]),
                SelectFilter::make('source')
                    ->options([
                        FirewallRule::SOURCE_MANUAL => 'Manual',
                        FirewallRule::SOURCE_AUTO_BAN => 'Auto-ban',
                        FirewallRule::SOURCE_LOGINGUARD => 'LoginGuard',
                        FirewallRule::SOURCE_AI => 'AI review',
                    ]),
                TrashedFilter::make(),
            ])
            ->recordActions([
                EditAction::make()->visible(static fn (): bool => AuthorizesFirewall::canManage()),
                DeleteAction::make()
                    ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                    ->before(static function (DeleteAction $action, FirewallRule $record): void {
                        self::refuseAllowlistLockout($action, [$record]);
                    }),
                ForceDeleteAction::make()->visible(static fn (): bool => AuthorizesFirewall::canManage()),
                RestoreAction::make()->visible(static fn (): bool => AuthorizesFirewall::canManage()),
            ])
            ->toolbarActions([
                DeleteBulkAction::make()
                    ->visible(static fn (): bool => AuthorizesFirewall::canManage())
                    ->before(static function (DeleteBulkAction $action, iterable $records): void {
                        self::refuseAllowlistLockout($action, $records);
                    }),
                ForceDeleteBulkAction::make()->visible(static fn (): bool => AuthorizesFirewall::canManage()),
                RestoreBulkAction::make()->visible(static fn (): bool => AuthorizesFirewall::canManage()),
            ]);
    }

    /**
     * @return Builder<FirewallRule>
     */
    public static function getEloquentQuery(): Builder
    {
        /** @var Builder<FirewallRule> $query */
        $query = parent::getEloquentQuery()
            ->withoutGlobalScopes([
                SoftDeletingScope::class,
            ]);

        return self::applyScopeConstraint($query);
    }

    public static function getPages(): array
    {
        return [
            'index' => ManageFirewallRules::route('/'),
        ];
    }

    /**
     * Whether deleting these rules (or replacing them with `$replacementCidr`) would remove the Allow rule that
     * admits the current admin to an Allowlist-protected panel.
     *
     * @param  iterable<mixed>  $records
     */
    public static function wouldLockOutByChanging(iterable $records, ?string $replacementCidr = null): bool
    {
        $plugin = FilamentFirewallPlugin::current();

        if ($plugin === null || $plugin->getPanelFirewallMode() !== FirewallMode::Allowlist) {
            return false;
        }

        $ids = [];

        foreach ($records as $record) {
            if ($record instanceof FirewallRule && $record->action === RuleAction::Allow && ! $record->trashed() && ! $record->isExpired()) {
                $ids[] = $record->id;
            }
        }

        if ($ids === []) {
            return false;
        }

        return app(FilamentFirewall::class)->wouldLoseAllowlistAccess($ids, $replacementCidr, $plugin->resolveFirewallScope());
    }

    /**
     * Whether the scope picked in the form is evaluated for the admin's own request (always true when the
     * panel does not manage several scopes).
     */
    private static function selectedScopeAffectsCurrentRequest(Get $get): bool
    {
        $plugin = FilamentFirewallPlugin::current();

        if ($plugin === null || ! $plugin->managesScopes()) {
            return true;
        }

        $selected = $get('scope');

        return $plugin->scopeAffectsCurrentRequest(is_string($selected) && trim($selected) !== '' ? trim($selected) : null);
    }

    /**
     * @param  iterable<mixed>  $records
     */
    private static function refuseAllowlistLockout(Action $action, iterable $records): void
    {
        if (! self::wouldLockOutByChanging($records)) {
            return;
        }

        Notification::make()
            ->danger()
            ->title(self::trans('filament-firewall::filament-firewall.notification.self_lockout_title', 'Refused self-lockout'))
            ->body(self::allowLockoutMessage())
            ->send();

        $action->cancel();
    }

    private static function allowLockoutMessage(): string
    {
        return self::trans(
            'filament-firewall::filament-firewall.validation.self_lockout_allow',
            'This Allow rule admits your current IP address to this Allowlist-protected panel; changing or removing it would lock you out.',
        );
    }

    private static function stateIsExpired(mixed $state): bool
    {
        if ($state instanceof \DateTimeInterface) {
            return $state->getTimestamp() <= time();
        }

        if (! is_string($state) || trim($state) === '') {
            return false;
        }

        try {
            return Carbon::parse($state)->isPast();
        } catch (\Throwable) {
            return false;
        }
    }

    private static function trans(string $key, string $fallback): string
    {
        $translated = trans($key);

        return is_string($translated) && $translated !== $key ? $translated : $fallback;
    }
}
