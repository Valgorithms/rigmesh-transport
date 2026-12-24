<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Runtime;

use React\EventLoop\LoopInterface;

/**
 * Cross-OS graceful shutdown controller handling POSIX signals (when available),
 * Windows console control events, and programmatic/in-band shutdown on every OS.
 */
final class SignalController
{
    /** @var list<callable(string): void> */
    private array $listeners = [];
    private bool $triggered = false;

    public function onShutdown(callable $listener): void
    {
        $this->listeners[] = $listener;
    }

    public function isTriggered(): bool
    {
        return $this->triggered;
    }

    /**
     * Attach OS-appropriate signal handlers without requiring POSIX pcntl on Windows.
     *
     * @return list<string> List of attached mechanisms for diagnostics.
     */
    public function attach(?LoopInterface $loop = null): array
    {
        $attached = ['in-band'];

        if (PHP_OS_FAMILY === 'Windows' && function_exists('sapi_windows_set_ctrl_handler')) {
            @sapi_windows_set_ctrl_handler(function (int $event): void {
                $this->triggerShutdown('windows-ctrl-' . $event);
            }, true);
            $attached[] = 'windows-ctrl-handler';
        } elseif ($loop !== null && defined('SIGINT') && defined('SIGTERM') && extension_loaded('pcntl')) {
            $loop->addSignal(SIGINT, fn () => $this->triggerShutdown('SIGINT'));
            $loop->addSignal(SIGTERM, fn () => $this->triggerShutdown('SIGTERM'));
            $attached[] = 'posix-signals';
        }

        return $attached;
    }

    public function triggerShutdown(string $reason = 'requested'): void
    {
        if ($this->triggered) {
            return;
        }
        $this->triggered = true;

        foreach ($this->listeners as $listener) {
            $listener($reason);
        }
    }
}
