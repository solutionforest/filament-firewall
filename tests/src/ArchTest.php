<?php

declare(strict_types=1);

arch('all package classes use strict types')
    ->expect('SolutionForest\FilamentFirewall')
    ->toUseStrictTypes();

arch('no debugging functions are left in source')
    ->expect(['dd', 'dump', 'ray', 'var_dump'])
    ->not->toBeUsed();

arch('enums are backed enums')
    ->expect('SolutionForest\FilamentFirewall\Enums')
    ->toBeEnums();

arch('data objects are readonly')
    ->expect('SolutionForest\FilamentFirewall\Data')
    ->toBeReadonly();
