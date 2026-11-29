<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource\Pages;

use Filament\Resources\Pages\ListRecords;
use Illuminate\Contracts\Support\Htmlable;
use SolutionForest\FilamentFirewall\Filament\Resources\FirewallAiReviewResource;
use SolutionForest\FilamentFirewall\Services\AiReviewService;
use SolutionForest\FilamentFirewall\Support\AuthorizesFirewall;

class ListFirewallAiReviews extends ListRecords
{
    protected static string $resource = FirewallAiReviewResource::class;

    public function getSubheading(): string|Htmlable|null
    {
        $mode = AiReviewService::banMode() === 'approve'
            ? 'Approval mode: the AI only recommends bans; nothing is blocked until you approve.'
            : 'Auto mode: the AI bans temporarily right away; confirm or unblock each auto-ban.';

        return AuthorizesFirewall::manageNotice()
            ?? 'AI verdicts are judgment calls, not proof. Check the evidence before you decide. '.$mode;
    }
}
