<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use InvalidArgumentException;
use Throwable;
use Valgorithms\Rigmesh\Security\DeviceIdentity;

/**
 * Tracks authenticated peer endpoint transitions (e.g., DHCP lease change or Wi-Fi <-> 5G handoff)
 * while preserving peer identity without regenerating WAN invites.
 *
 * Security & privacy invariants:
 * - Requires authenticated updates with strictly monotonic sequence numbers and unique nonces.
 * - Enforces per-peer sliding-window rate limiting to prevent spoofing and flapping.
 * - Public transition records and summaries never include raw IP addresses, hostnames, or nonces.
 */
final class EndpointRoamer
{
    public const string ROAM_DOMAIN = 'RIGMESH-ENDPOINT-ROAM-V1';
    private const int MAX_NONCES_PER_PEER = 64;
    private const int MAX_NONCE_BYTES = 256;

    /**
     * @var array<string, array{
     *     endpoint: EndpointAddress,
     *     lastSeq: int,
     *     seenNonces: array<string, true>,
     *     transitionTimes: list<float>,
     * }>
     */
    private array $peers = [];

    /** @var list<array<string, mixed>> */
    private array $history = [];

    private int $acceptedTransitions = 0;
    private int $rejectedTransitions = 0;
    private int $familySwitches = 0;

    public function __construct(
        private readonly int $maxTransitionsPerWindow = 4,
        private readonly float $windowSeconds = 10.0,
        private readonly int $maxHistory = 100,
    ) {
        if ($maxTransitionsPerWindow <= 0) {
            throw new InvalidArgumentException('maxTransitionsPerWindow must be positive.');
        }
        if ($windowSeconds <= 0.0 || !is_finite($windowSeconds)) {
            throw new InvalidArgumentException('windowSeconds must be finite and positive.');
        }
        if ($maxHistory <= 0) {
            throw new InvalidArgumentException('maxHistory must be positive.');
        }
    }

    public static function canonicalTranscript(
        string $peerId,
        EndpointAddress $endpoint,
        int $seq,
        string $nonce,
    ): string {
        return self::ROAM_DOMAIN . '|' . $peerId . '|' . $endpoint->format() . '|' . $seq . '|' . $nonce;
    }

    public function registerPeer(
        string $peerId,
        EndpointAddress $endpoint,
        int $initialSeq = 0,
        ?float $now = null,
    ): void {
        if ($peerId === '') {
            throw new InvalidArgumentException('peerId must not be empty.');
        }
        if ($initialSeq < 0) {
            throw new InvalidArgumentException('initialSeq must not be negative.');
        }

        $ts = $now ?? (hrtime(true) / 1e9);
        $this->peers[$peerId] = [
            'endpoint' => $endpoint,
            'lastSeq' => $initialSeq,
            'seenNonces' => [],
            'transitionTimes' => [],
        ];

        $this->recordHistory([
            'peer_id' => $peerId,
            'accepted' => true,
            'changed' => false,
            'reason' => 'registered',
            'seq' => $initialSeq,
            'from_family' => null,
            'to_family' => $endpoint->family(),
            'from_port' => null,
            'to_port' => $endpoint->port,
            'family_changed' => false,
            'is_loopback' => $endpoint->isLoopback(),
            'timestamp_monotonic' => $ts,
        ]);
    }

    public function currentEndpoint(string $peerId): ?EndpointAddress
    {
        return $this->peers[$peerId]['endpoint'] ?? null;
    }

    public function removePeer(string $peerId): void
    {
        unset($this->peers[$peerId]);
    }

    /**
     * Verify an Ed25519-signed roam update against the peer's derived peerId and apply it.
     *
     * @return array<string, mixed> Sanitized transition record (never contains raw IP/host/nonce).
     */
    public function updateSignedEndpoint(
        string $peerId,
        EndpointAddress $newEndpoint,
        int $seq,
        string $nonce,
        string $signature,
        string $ed25519PublicKey,
        ?float $now = null,
    ): array {
        $authenticated = false;
        try {
            $derivedPeerId = DeviceIdentity::peerIdFromPublicKey($ed25519PublicKey);
            if ($derivedPeerId === $peerId) {
                $transcript = self::canonicalTranscript($peerId, $newEndpoint, $seq, $nonce);
                $authenticated = DeviceIdentity::verify($transcript, $signature, $ed25519PublicKey);
            }
        } catch (Throwable) {
            $authenticated = false;
        }

        return $this->updateEndpoint($peerId, $newEndpoint, $seq, $nonce, $authenticated, $now);
    }

    /**
     * Apply a roam update whose authentication check has already been verified by the caller.
     *
     * @return array<string, mixed> Sanitized transition record (never contains raw IP/host/nonce).
     */
    public function updateEndpoint(
        string $peerId,
        EndpointAddress $newEndpoint,
        int $seq,
        string $nonce,
        bool $authenticated,
        ?float $now = null,
    ): array {
        $ts = $now ?? (hrtime(true) / 1e9);
        $state = $this->peers[$peerId] ?? null;
        if ($state === null) {
            return $this->reject($peerId, $newEndpoint, $seq, 'unknown_peer', null, $ts);
        }

        $current = $state['endpoint'];
        if (!$authenticated) {
            return $this->reject($peerId, $newEndpoint, $seq, 'unauthenticated', $current, $ts);
        }
        if ($nonce === '' || strlen($nonce) > self::MAX_NONCE_BYTES || preg_match('/[\x00-\x1F\x7F]/', $nonce) === 1) {
            return $this->reject($peerId, $newEndpoint, $seq, 'invalid_nonce', $current, $ts);
        }
        if ($seq <= $state['lastSeq']) {
            return $this->reject($peerId, $newEndpoint, $seq, 'stale_sequence', $current, $ts);
        }
        if (isset($state['seenNonces'][$nonce])) {
            return $this->reject($peerId, $newEndpoint, $seq, 'replayed_nonce', $current, $ts);
        }

        $unchanged = $current->equals($newEndpoint);
        $cutoff = $ts - $this->windowSeconds;
        $recentTimes = array_values(array_filter(
            $state['transitionTimes'],
            static fn (float $t): bool => $t > $cutoff,
        ));

        if (!$unchanged && count($recentTimes) >= $this->maxTransitionsPerWindow) {
            $this->peers[$peerId]['transitionTimes'] = $recentTimes;

            return $this->reject($peerId, $newEndpoint, $seq, 'rate_limited', $current, $ts);
        }

        $seenNonces = $state['seenNonces'];
        $seenNonces[$nonce] = true;
        if (count($seenNonces) > self::MAX_NONCES_PER_PEER) {
            $seenNonces = array_slice($seenNonces, -self::MAX_NONCES_PER_PEER, null, true);
        }

        $familyChanged = $current->family() !== $newEndpoint->family();
        if (!$unchanged) {
            $recentTimes[] = $ts;
            $this->acceptedTransitions++;
            if ($familyChanged) {
                $this->familySwitches++;
            }
        }

        $this->peers[$peerId] = [
            'endpoint' => $newEndpoint,
            'lastSeq' => $seq,
            'seenNonces' => $seenNonces,
            'transitionTimes' => $recentTimes,
        ];

        $record = [
            'peer_id' => $peerId,
            'accepted' => true,
            'changed' => !$unchanged,
            'reason' => $unchanged ? 'unchanged' : 'roamed',
            'seq' => $seq,
            'from_family' => $current->family(),
            'to_family' => $newEndpoint->family(),
            'from_port' => $current->port,
            'to_port' => $newEndpoint->port,
            'family_changed' => $familyChanged,
            'is_loopback' => $newEndpoint->isLoopback(),
            'timestamp_monotonic' => $ts,
        ];
        $this->recordHistory($record);

        return $record;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function transitions(): array
    {
        return $this->history;
    }

    /**
     * Sanitized aggregate telemetry containing zero raw IP addresses, hostnames, or nonces.
     *
     * @return array{
     *     peer_count: int,
     *     accepted_transitions: int,
     *     rejected_transitions: int,
     *     family_switches: int,
     *     recent_transitions: list<array<string, mixed>>,
     * }
     */
    public function summary(): array
    {
        return [
            'peer_count' => count($this->peers),
            'accepted_transitions' => $this->acceptedTransitions,
            'rejected_transitions' => $this->rejectedTransitions,
            'family_switches' => $this->familySwitches,
            'recent_transitions' => $this->history,
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function reject(
        string $peerId,
        EndpointAddress $target,
        int $seq,
        string $reason,
        ?EndpointAddress $current,
        float $ts,
    ): array {
        $this->rejectedTransitions++;
        $record = [
            'peer_id' => $peerId,
            'accepted' => false,
            'changed' => false,
            'reason' => $reason,
            'seq' => $seq,
            'from_family' => $current?->family(),
            'to_family' => $target->family(),
            'from_port' => $current?->port,
            'to_port' => $target->port,
            'family_changed' => $current !== null && $current->family() !== $target->family(),
            'is_loopback' => $target->isLoopback(),
            'timestamp_monotonic' => $ts,
        ];
        $this->recordHistory($record);

        return $record;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function recordHistory(array $record): void
    {
        $this->history[] = $record;
        if (count($this->history) > $this->maxHistory) {
            array_shift($this->history);
        }
    }
}
