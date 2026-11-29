<?php

declare(strict_types=1);

use Illuminate\Process\PendingProcess;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\File;
use Illuminate\Support\Facades\Process;
use SolutionForest\FilamentFirewall\Ai\AiException;
use SolutionForest\FilamentFirewall\Ai\AiManager;
use SolutionForest\FilamentFirewall\Ai\AiResponseParser;
use SolutionForest\FilamentFirewall\Ai\Drivers\CliDriver;
use SolutionForest\FilamentFirewall\Enums\AiVerdict;
use SolutionForest\FilamentFirewall\Models\FirewallAiReview;
use SolutionForest\FilamentFirewall\Models\FirewallEvent;
use SolutionForest\FilamentFirewall\Services\AiReviewService;

const CLI_ANSWER = ['results' => [['id' => 't1', 'verdict' => 'benign', 'confidence' => 100, 'summary' => 'ok', 'evidence' => []]]];

beforeEach(function (): void {
    Cache::flush();
    config()->set('filament-firewall.ai.enabled', true);
});

function cliDriver(string $preset, array $overrides = []): CliDriver
{
    return CliDriver::fromConfig(['driver' => 'cli', 'preset' => $preset, ...$overrides]);
}

function completeWith(CliDriver $driver): string
{
    return $driver->complete('SYSTEM RULES', 'DATA PROMPT', AiResponseParser::schema());
}

it('runs Claude Code without tools, with the JSON schema, and the prompt on stdin', function (): void {
    Process::fake(['*' => Process::result(json_encode(['is_error' => false, 'result' => '', 'structured_output' => CLI_ANSWER]))]);

    $answer = completeWith(cliDriver('claude', ['model' => 'sonnet']));

    expect(json_decode($answer, true))->toBe(CLI_ANSWER);

    Process::assertRan(function (PendingProcess $process): bool {
        $command = $process->command;

        return is_array($command)
            && $command[0] === 'claude'
            && in_array('--print', $command, true)
            && $command[array_search('--tools', $command, true) + 1] === ''
            && $command[array_search('--model', $command, true) + 1] === 'sonnet'
            && str_contains($command[array_search('--json-schema', $command, true) + 1], '"results"')
            && str_contains((string) $process->input, 'SYSTEM RULES')
            && str_contains((string) $process->input, 'DATA PROMPT')
            && ! in_array('DATA PROMPT', $command, true)
            && str_contains((string) $process->path, 'filament-firewall-ai-');
    });
});

it('reads the Codex answer from the output file and runs it read-only', function (): void {
    Process::fake(function (PendingProcess $process) {
        $command = $process->command;
        File::put($command[array_search('--output-last-message', $command, true) + 1], json_encode(CLI_ANSWER));

        return Process::result('progress noise');
    });

    expect(json_decode(completeWith(cliDriver('codex')), true))->toBe(CLI_ANSWER);

    Process::assertRan(fn (PendingProcess $process): bool => $process->command[0] === 'codex'
        && $process->command[array_search('--sandbox', $process->command, true) + 1] === 'read-only'
        && File::exists($process->command[array_search('--output-schema', $process->command, true) + 1]) === false
        && end($process->command) === '-'
        && str_contains((string) $process->input, 'DATA PROMPT')
        && ! in_array('--model', $process->command, true));
});

it('removes its temporary directory after each call', function (): void {
    $paths = [];
    Process::fake(function (PendingProcess $process) use (&$paths) {
        $paths[] = $process->path;

        return Process::result(json_encode(CLI_ANSWER));
    });

    completeWith(cliDriver('pi'));

    expect($paths)->toHaveCount(1)
        ->and(File::isDirectory((string) $paths[0]))->toBeFalse();
});

it('passes the prompt as an argument for Cursor, opencode, pi and Grok', function (string $preset, string $binary): void {
    Process::fake(['*' => Process::result("Here you go:\n```json\n".json_encode(CLI_ANSWER)."\n```")]);

    $answer = completeWith(cliDriver($preset));

    expect(app(AiResponseParser::class)->parse($answer, ['t1']))->toHaveCount(1);

    Process::assertRan(fn (PendingProcess $process): bool => $process->command[0] === $binary
        && str_contains((string) end($process->command), 'DATA PROMPT')
        && $process->input === null);
})->with([
    ['opencode', 'opencode'],
    ['pi', 'pi'],
    ['grok', 'grok'],
]);

it('unwraps the Cursor JSON envelope', function (): void {
    Process::fake(['*' => Process::result(json_encode(['type' => 'result', 'is_error' => false, 'result' => json_encode(CLI_ANSWER)]))]);

    expect(json_decode(completeWith(cliDriver('cursor', ['model' => 'gpt-5'])), true))->toBe(CLI_ANSWER);

    Process::assertRan(fn (PendingProcess $process): bool => $process->command[0] === 'cursor-agent'
        && $process->command[array_search('--mode', $process->command, true) + 1] === 'ask'
        && $process->command[array_search('--model', $process->command, true) + 1] === 'gpt-5');
});

it('reports CLI errors as AiException', function (): void {
    Process::fake(['*' => Process::result('', 'Not logged in. Run claude login.', 1)]);

    expect(fn () => completeWith(cliDriver('claude')))
        ->toThrow(AiException::class, 'The claude CLI exited with code 1: Not logged in. Run claude login.');
});

it('reports envelope errors as AiException', function (): void {
    Process::fake(['*' => Process::result(json_encode(['is_error' => true, 'result' => 'Usage limit reached']))]);

    expect(fn () => completeWith(cliDriver('claude')))
        ->toThrow(AiException::class, 'reported an error: Usage limit reached');
});

it('rejects unknown presets and empty commands', function (): void {
    expect(fn () => cliDriver('nope'))->toThrow(AiException::class, 'Unknown CLI preset [nope]')
        ->and(fn () => CliDriver::fromConfig(['driver' => 'cli', 'command' => []]))->toThrow(AiException::class);
});

it('supports a fully custom command', function (): void {
    Process::fake(['*' => Process::result(json_encode(CLI_ANSWER))]);

    $driver = CliDriver::fromConfig(['driver' => 'cli', 'command' => ['/opt/bin/my-agent', '--quiet', '{model}'], 'model' => 'x', 'model_flag' => '-m']);

    expect($driver->label())->toBe('cli:my-agent:x');
    completeWith($driver);

    Process::assertRan(fn (PendingProcess $process): bool => $process->command === ['/opt/bin/my-agent', '--quiet', '-m', 'x']
        && str_contains((string) $process->input, 'DATA PROMPT'));
});

it('reviews blocked traffic end to end through the cli connection', function (): void {
    config()->set('filament-firewall.ai.connection', 'cli');
    config()->set('filament-firewall.ai.connections.cli.preset', 'claude');

    foreach (range(1, 3) as $i) {
        FirewallEvent::query()->create([
            'ip' => '203.0.113.10', 'reason' => FirewallEvent::REASON_PROBE, 'method' => 'GET',
            'path' => '/.env', 'status_code' => 404, 'created_at' => now(),
        ]);
    }

    Process::fake(['*' => Process::result(json_encode(['is_error' => false, 'structured_output' => ['results' => [
        ['id' => 's1', 'verdict' => 'malicious', 'confidence' => 60, 'summary' => 'Env file probing', 'evidence' => []],
    ]]]))]);

    expect(app(AiManager::class)->driver())->toBeInstanceOf(CliDriver::class);

    $report = app(AiReviewService::class)->run();

    expect($report->reviewed)->toBe(1)
        ->and(FirewallAiReview::query()->sole()->verdict)->toBe(AiVerdict::Malicious)
        ->and(FirewallAiReview::query()->sole()->model)->toBe('cli:claude');
});
