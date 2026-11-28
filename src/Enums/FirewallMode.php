<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Enums;

enum FirewallMode: string
{
    /** Allow traffic by default; block deny rules, auto-bans, probes, and rate-limit abuse. */
    case Protect = 'protect';

    /** Deny traffic by default unless explicitly allowlisted by IP/CIDR or bypass config. */
    case Allowlist = 'allowlist';
}
