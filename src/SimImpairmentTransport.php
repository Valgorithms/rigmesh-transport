<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;

use function React\Promise\reject;

/**
 * Deterministic seeded transport wrapper injecting delay, jitter, bandwidth limits, stalls, drops, and runtime link cuts.
 */
final class SimImpairmentTransport implements TransportInterface
{
    private readonly LoopInterface $loop;
    private int $rngState;
    private bool $cut = false;
    private float $lastSyntheticRttMs = 0.0;

    public function __construct(
        private readonly TransportInterface $inner,
        private SimProfile $profile,
        int $seed = 42,
        ?LoopInterface $loop = null,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly bool $realSleep = true,
    ) {
        $this->rngState = $seed === 0 ? 1 : $seed;
        $this->loop = $loop ?? Loop::get();
    }

    public function name(): string
    {
        return 'sim:' . $this->profile->name;
    }

    public function linkInfo(): LinkInfo
    {
        return $this->profile->toLinkInfo($this->osEnv);
    }

    public function setProfile(SimProfile $profile): void
    {
        $this->profile = $profile;
    }

    public function setCut(bool $cut): void
    {
        $this->cut = $cut;
    }

    public function lastSyntheticRttMs(): float
    {
        return $this->lastSyntheticRttMs;
    }

    public function estimateRoundTripMs(int $requestBytes, int $responseBytes): float
    {
        $u1 = ($this->nextUnit() * 2.0) - 1.0;
        $u2 = ($this->nextUnit() * 2.0) - 1.0;
        $upDelay = max(0.05, $this->profile->oneWayBaseMs + $u1 * $this->profile->oneWayJitterMs);
        $downDelay = max(0.05, $this->profile->oneWayBaseMs + $u2 * $this->profile->oneWayJitterMs);

        $bwBytesPerMs = max(1.0, ($this->profile->bandwidthMbps * 1_000_000.0) / 8.0 / 1000.0);
        $txMs = ($requestBytes + $responseBytes) / $bwBytesPerMs;

        $stallMs = $this->nextUnit() < $this->profile->stallProbability ? $this->profile->stallMs : 0.0;

        return $upDelay + $downDelay + $txMs + $stallMs;
    }

    public function sendFrame(Frame $frame): PromiseInterface
    {
        if ($this->cut) {
            return reject(new RuntimeException("Simulated link '{$this->profile->name}' is disconnected."));
        }
        if ($this->nextUnit() < $this->profile->dropProbability) {
            return reject(new RuntimeException("Simulated packet drop on '{$this->profile->name}'."));
        }

        $reqBytes = strlen($frame->payload) + strlen((string) json_encode($frame->header)) + 12;
        $estRttMs = $this->estimateRoundTripMs($reqBytes, 4096);
        $this->lastSyntheticRttMs = $estRttMs;

        if (!$this->realSleep) {
            return $this->inner->sendFrame($frame);
        }

        $deferred = new Deferred();
        $delaySec = max(0.0005, min(0.5, $estRttMs / 1000.0));
        $this->loop->addTimer($delaySec, function () use ($frame, $deferred): void {
            if ($this->cut) {
                $deferred->reject(new RuntimeException("Simulated link '{$this->profile->name}' disconnected in flight."));

                return;
            }
            $this->inner->sendFrame($frame)->then(
                static fn (Frame $reply) => $deferred->resolve($reply),
                static fn (\Throwable $e) => $deferred->reject($e),
            );
        });

        return $deferred->promise();
    }

    public function close(): void
    {
        $this->inner->close();
    }

    private function nextUnit(): float
    {
        // Deterministic xorshift32
        $x = $this->rngState;
        $x ^= ($x << 13) & 0xFFFFFFFF;
        $x ^= ($x >> 17) & 0x7FFFFFFF;
        $x ^= ($x << 5) & 0xFFFFFFFF;
        $this->rngState = $x & 0x7FFFFFFF;

        return ($this->rngState % 1_000_000) / 1_000_000.0;
    }
}
