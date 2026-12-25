<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use InvalidArgumentException;

/**
 * Pure direct <-> relay failover state machine with bounded recovery probing
 * and symmetric cooldown hysteresis to prevent path flapping.
 */
final class RelayFailoverController
{
    public const string MODE_DIRECT = 'direct';
    public const string MODE_RELAY = 'relay';

    private string $mode;
    private int $consecutiveLosses = 0;
    private int $consecutiveHighRtt = 0;
    private int $consecutiveProbeSuccesses = 0;
    private int $probesSentInEpoch = 0;
    private ?float $lastProbeAt = null;
    private ?float $lastTransitionAt = null;
    private ?float $lastRttMs = null;
    private int $promotionCount = 0;
    private int $demotionCount = 0;

    /** @var list<array{from: string, to: string, reason: string, timestamp_monotonic: float}> */
    private array $history = [];

    public function __construct(
        private readonly int $lossThreshold = 3,
        private readonly int $highRttThreshold = 3,
        private readonly float $maxRttMs = 150.0,
        private readonly float $probeIntervalSeconds = 5.0,
        private readonly int $maxProbesPerEpoch = 12,
        private readonly int $recoverySuccessThreshold = 3,
        private readonly float $cooldownSeconds = 10.0,
        bool $initialDirect = true,
        private readonly int $maxHistory = 100,
    ) {
        if ($lossThreshold <= 0) {
            throw new InvalidArgumentException('lossThreshold must be positive.');
        }
        if ($highRttThreshold <= 0) {
            throw new InvalidArgumentException('highRttThreshold must be positive.');
        }
        if ($maxRttMs <= 0.0 || !is_finite($maxRttMs)) {
            throw new InvalidArgumentException('maxRttMs must be finite and positive.');
        }
        if ($probeIntervalSeconds <= 0.0 || !is_finite($probeIntervalSeconds)) {
            throw new InvalidArgumentException('probeIntervalSeconds must be finite and positive.');
        }
        if ($maxProbesPerEpoch <= 0) {
            throw new InvalidArgumentException('maxProbesPerEpoch must be positive.');
        }
        if ($recoverySuccessThreshold <= 0) {
            throw new InvalidArgumentException('recoverySuccessThreshold must be positive.');
        }
        if ($cooldownSeconds < 0.0 || !is_finite($cooldownSeconds)) {
            throw new InvalidArgumentException('cooldownSeconds must be finite and non-negative.');
        }
        if ($maxHistory <= 0) {
            throw new InvalidArgumentException('maxHistory must be positive.');
        }

        $this->mode = $initialDirect ? self::MODE_DIRECT : self::MODE_RELAY;
    }

    public function mode(): string
    {
        return $this->mode;
    }

    public function isDirect(): bool
    {
        return $this->mode === self::MODE_DIRECT;
    }

    public function isRelayed(): bool
    {
        return $this->mode === self::MODE_RELAY;
    }

    public function probesSentInEpoch(): int
    {
        return $this->probesSentInEpoch;
    }

    public function isProbeBudgetExhausted(): bool
    {
        return $this->probesSentInEpoch >= $this->maxProbesPerEpoch;
    }

    /**
     * Record a lost direct UDP packet or timeout. Returns true if the session promoted to relay.
     */
    public function recordDirectLoss(?float $now = null): bool
    {
        if ($this->mode !== self::MODE_DIRECT) {
            return false;
        }

        $ts = $now ?? (hrtime(true) / 1e9);
        $this->consecutiveLosses++;

        if ($this->consecutiveLosses >= $this->lossThreshold && $this->cooldownElapsed($ts)) {
            $this->transitionTo(self::MODE_RELAY, 'direct_loss_threshold', $ts);

            return true;
        }

        return false;
    }

    /**
     * Record a direct UDP RTT observation in milliseconds. Returns true if the session promoted to relay.
     */
    public function recordDirectSample(float $rttMs, ?float $now = null): bool
    {
        self::assertValidRtt($rttMs);
        $ts = $now ?? (hrtime(true) / 1e9);
        $this->lastRttMs = $rttMs;

        if ($this->mode !== self::MODE_DIRECT) {
            return false;
        }

        $this->consecutiveLosses = 0;
        if ($rttMs > $this->maxRttMs) {
            $this->consecutiveHighRtt++;
            if ($this->consecutiveHighRtt >= $this->highRttThreshold && $this->cooldownElapsed($ts)) {
                $this->transitionTo(self::MODE_RELAY, 'rtt_spike_threshold', $ts);

                return true;
            }

            return false;
        }

        $this->consecutiveHighRtt = 0;

        return false;
    }

    public function shouldSendProbe(?float $now = null): bool
    {
        if ($this->mode !== self::MODE_RELAY || $this->isProbeBudgetExhausted()) {
            return false;
        }

        $ts = $now ?? (hrtime(true) / 1e9);
        $reference = $this->lastProbeAt ?? $this->lastTransitionAt;
        if ($reference === null) {
            return true;
        }

        return ($ts - $reference) >= $this->probeIntervalSeconds;
    }

    public function markProbeSent(?float $now = null): bool
    {
        $ts = $now ?? (hrtime(true) / 1e9);
        if (!$this->shouldSendProbe($ts)) {
            return false;
        }

        $this->probesSentInEpoch++;
        $this->lastProbeAt = $ts;

        return true;
    }

    /**
     * Record the result of a direct-UDP recovery probe while in relay mode.
     * Returns true if the session demoted cleanly back to direct mode.
     */
    public function recordProbeResult(bool $success, ?float $rttMs = null, ?float $now = null): bool
    {
        if ($rttMs !== null) {
            self::assertValidRtt($rttMs);
            $this->lastRttMs = $rttMs;
        }

        if ($this->mode !== self::MODE_RELAY) {
            return false;
        }

        if (!$success || ($rttMs !== null && $rttMs > $this->maxRttMs)) {
            $this->consecutiveProbeSuccesses = 0;

            return false;
        }

        $ts = $now ?? (hrtime(true) / 1e9);
        $this->consecutiveProbeSuccesses++;

        if ($this->consecutiveProbeSuccesses >= $this->recoverySuccessThreshold && $this->cooldownElapsed($ts)) {
            $this->transitionTo(self::MODE_DIRECT, 'direct_probe_recovered', $ts);

            return true;
        }

        return false;
    }

    /**
     * Re-arm the bounded recovery probe counter (for example after an authenticated endpoint roam).
     */
    public function resetProbeBudget(): void
    {
        $this->probesSentInEpoch = 0;
        $this->lastProbeAt = null;
        $this->consecutiveProbeSuccesses = 0;
    }

    /**
     * @return array{
     *     mode: string,
     *     consecutive_losses: int,
     *     consecutive_high_rtt: int,
     *     consecutive_probe_successes: int,
     *     probes_sent_in_epoch: int,
     *     max_probes_per_epoch: int,
     *     promotion_count: int,
     *     demotion_count: int,
     *     last_rtt_ms: ?float,
     *     transitions: list<array{from: string, to: string, reason: string, timestamp_monotonic: float}>,
     * }
     */
    public function summary(): array
    {
        return [
            'mode' => $this->mode,
            'consecutive_losses' => $this->consecutiveLosses,
            'consecutive_high_rtt' => $this->consecutiveHighRtt,
            'consecutive_probe_successes' => $this->consecutiveProbeSuccesses,
            'probes_sent_in_epoch' => $this->probesSentInEpoch,
            'max_probes_per_epoch' => $this->maxProbesPerEpoch,
            'promotion_count' => $this->promotionCount,
            'demotion_count' => $this->demotionCount,
            'last_rtt_ms' => $this->lastRttMs,
            'transitions' => $this->history,
        ];
    }

    private function cooldownElapsed(float $now): bool
    {
        return $this->lastTransitionAt === null || ($now - $this->lastTransitionAt) >= $this->cooldownSeconds;
    }

    private function transitionTo(string $targetMode, string $reason, float $now): void
    {
        $from = $this->mode;
        $this->mode = $targetMode;
        $this->consecutiveLosses = 0;
        $this->consecutiveHighRtt = 0;
        $this->consecutiveProbeSuccesses = 0;
        $this->probesSentInEpoch = 0;
        $this->lastProbeAt = null;
        $this->lastTransitionAt = $now;

        if ($targetMode === self::MODE_RELAY) {
            $this->promotionCount++;
        } else {
            $this->demotionCount++;
        }

        $this->history[] = [
            'from' => $from,
            'to' => $targetMode,
            'reason' => $reason,
            'timestamp_monotonic' => $now,
        ];
        if (count($this->history) > $this->maxHistory) {
            array_shift($this->history);
        }
    }

    private static function assertValidRtt(float $rttMs): void
    {
        if ($rttMs < 0.0 || !is_finite($rttMs)) {
            throw new InvalidArgumentException("RTT observation must be finite and non-negative: {$rttMs}.");
        }
    }
}
