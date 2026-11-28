<?php

declare(strict_types=1);

namespace SolutionForest\FilamentFirewall\Commands;

use Illuminate\Console\Command;
use SolutionForest\FilamentFirewall\Ai\AiException;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Ai\AiResponseParser;

/**
 * Checks that the configured AI connection answers with valid structured JSON (no traffic data is sent).
 */
final class AiTestCommand extends Command
{
    protected $signature = 'filament-firewall:ai-test
        {--connection= : Connection name from filament-firewall.ai.connections (defaults to ai.connection)}';

    protected $description = 'Check that the configured AI connection is reachable and returns valid JSON.';

    public function handle(AiManager $ai, AiResponseParser $parser): int
    {
        $rawConnection = $this->option('connection');
        $connection = is_string($rawConnection) && trim($rawConnection) !== '' ? trim($rawConnection) : $ai->connectionName();

        try {
            $driver = $ai->driver($connection);
            $raw = $driver->complete(
                'You are a connectivity check. Answer with JSON only.',
                'Return {"results":[{"id":"t1","verdict":"benign","confidence":100,"summary":"Connection works.","evidence":[]}]}',
                AiResponseParser::schema(),
            );
            $results = $parser->parse($raw, ['t1']);
        } catch (AiException $exception) {
            $this->components->error("AI connection [{$connection}] failed: ".$exception->getMessage());

            return self::FAILURE;
        }

        if ($results === []) {
            $this->components->error("AI connection [{$connection}] answered, but not in the expected format.");

            return self::FAILURE;
        }

        $this->components->info("AI connection [{$connection}] works ({$driver->label()}).");

        if (! $ai->enabled()) {
            $this->components->warn('Set FILAMENT_FIREWALL_AI_ENABLED=true to schedule reviews.');
        }

        return self::SUCCESS;
    }
}
