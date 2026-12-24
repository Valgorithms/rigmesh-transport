<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Runtime;

use RuntimeException;

/**
 * Cross-OS child process supervisor using array-form proc_open (no shell, no non-blocking anonymous pipes).
 * Terminates process trees cleanly on both Windows (taskkill /T /F) and POSIX (SIGTERM/SIGKILL).
 */
final class ProcessSupervisor
{
    /** @var resource|null */
    private $process = null;
    /** @var array<int, resource> */
    private array $pipes = [];
    private ?int $pid = null;

    /**
     * @param list<string> $command
     * @param array<string, string>|null $env
     */
    public function start(array $command, ?string $cwd = null, ?array $env = null): int
    {
        if ($command === []) {
            throw new RuntimeException('Cannot start empty command.');
        }

        $proc = @proc_open(
            $command,
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes,
            $cwd,
            $env,
            ['bypass_shell' => true],
        );

        if (!is_resource($proc)) {
            throw new RuntimeException('Failed to spawn child process: ' . $command[0]);
        }

        fclose($pipes[0]);
        $this->process = $proc;
        $this->pipes = $pipes;

        $status = proc_get_status($proc);
        $this->pid = $status['pid'] ?? null;

        return $this->pid ?? 0;
    }

    public function readReadyLine(): ?string
    {
        if (!isset($this->pipes[1]) || !is_resource($this->pipes[1])) {
            return null;
        }
        $line = fgets($this->pipes[1]);

        return is_string($line) ? trim($line) : null;
    }

    public function pid(): ?int
    {
        return $this->pid;
    }

    public function stop(bool $force = false): int
    {
        if (!is_resource($this->process)) {
            return 0;
        }

        $status = proc_get_status($this->process);
        if (($status['running'] ?? false) === true) {
            if ($force && $this->pid !== null && $this->pid > 0) {
                $this->killTree($this->pid);
            } else {
                @proc_terminate($this->process);
            }
        }

        foreach ([1, 2] as $fd) {
            if (isset($this->pipes[$fd]) && is_resource($this->pipes[$fd])) {
                fclose($this->pipes[$fd]);
            }
        }
        $this->pipes = [];

        $exit = proc_close($this->process);
        $this->process = null;
        $this->pid = null;

        return $exit;
    }

    private function killTree(int $pid): void
    {
        if (PHP_OS_FAMILY === 'Windows') {
            $p = @proc_open(
                ['taskkill', '/PID', (string) $pid, '/T', '/F'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes,
                null,
                null,
                ['bypass_shell' => true],
            );
            if (is_resource($p)) {
                fclose($pipes[0]);
                fclose($pipes[1]);
                fclose($pipes[2]);
                proc_close($p);
            }

            return;
        }

        if (function_exists('posix_kill')) {
            @posix_kill($pid, 15);
        } elseif (is_resource($this->process)) {
            @proc_terminate($this->process, 15);
        }
    }
}
