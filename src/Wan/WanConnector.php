<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\IceCandidate;
use Valgorithms\Rigmesh\Protocol\Dto\WanLinkMetrics;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TransportInterface;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Direct-first WAN connector: probes UDP candidates in descending priority order for direct P2P
 * (NetworkScope::WanDirect) and transparently falls back to RelayedTransportClient
 * (NetworkScope::WanRelayed) when direct UDP hole punching fails or is blocked.
 */
final class WanConnector
{
    private readonly LoopInterface $loop;
    private ?WanLinkMetrics $lastMetrics = null;

    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        ?LoopInterface $loop = null,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly string $bindUri = '127.0.0.1:0',
    ) {
        $this->loop = $loop ?? Loop::get();
    }

    public function lastMetrics(): ?WanLinkMetrics
    {
        return $this->lastMetrics;
    }

    /**
     * @param list<IceCandidate> $candidates
     * @return PromiseInterface<TransportInterface>
     */
    public function connect(
        array $candidates,
        string $targetPeerId,
        string $relayUri,
        float $directTimeoutSeconds = 0.5,
        float $relayTimeoutSeconds = 5.0,
    ): PromiseInterface {
        $udpCandidates = array_values(array_filter(
            $candidates,
            static fn (IceCandidate $c): bool => strtolower($c->transport) === 'udp' && $c->address !== '' && $c->port > 0,
        ));
        usort(
            $udpCandidates,
            static fn (IceCandidate $a, IceCandidate $b): int => $b->priority <=> $a->priority,
        );

        return $this->tryDirectCandidates($udpCandidates, 0, $directTimeoutSeconds)->then(
            static function (TransportInterface $direct): TransportInterface {
                return $direct;
            },
            function (Throwable $_) use ($targetPeerId, $relayUri, $relayTimeoutSeconds): TransportInterface {
                $this->lastMetrics = new WanLinkMetrics(
                    networkScope: NetworkScope::WanRelayed,
                    rttP50Ms: 0.0,
                    rttP95Ms: 0.0,
                    jitterMs: 0.0,
                    packetLossPercent: 0.0,
                    estimatedMbps: 0.0,
                    natSymmetricDetected: false,
                    provenance: Provenance::Measured,
                    osEnv: $this->osEnv,
                );

                return new RelayedTransportClient(
                    relayUri: $relayUri,
                    targetPeerId: $targetPeerId,
                    identity: $this->identity,
                    trustStore: $this->trustStore,
                    timeoutSeconds: $relayTimeoutSeconds,
                    loop: $this->loop,
                    osEnv: $this->osEnv,
                );
            },
        );
    }

    /**
     * @param list<IceCandidate> $candidates
     * @return PromiseInterface<TransportInterface>
     */
    private function tryDirectCandidates(array $candidates, int $index, float $timeoutSeconds): PromiseInterface
    {
        if (!isset($candidates[$index])) {
            return reject(new RuntimeException('No direct UDP candidate responded.'));
        }

        $candidate = $candidates[$index];
        $endpoint = str_contains($candidate->address, ':')
            ? "[{$candidate->address}]:{$candidate->port}"
            : "{$candidate->address}:{$candidate->port}";

        $client = new UdpTransportClient(
            peerEndpoint: $endpoint,
            identity: $this->identity,
            trustStore: $this->trustStore,
            timeoutSeconds: max(0.5, $timeoutSeconds),
            loop: $this->loop,
            bindUri: $this->bindUri,
            networkScope: NetworkScope::WanDirect,
            osEnv: $this->osEnv,
        );

        return $client->probeRttMs($timeoutSeconds)->then(
            function (float $rttMs) use ($client): PromiseInterface {
                $this->lastMetrics = new WanLinkMetrics(
                    networkScope: NetworkScope::WanDirect,
                    rttP50Ms: $rttMs,
                    rttP95Ms: $rttMs,
                    jitterMs: 0.0,
                    packetLossPercent: 0.0,
                    estimatedMbps: 0.0,
                    natSymmetricDetected: false,
                    provenance: Provenance::Measured,
                    osEnv: $this->osEnv,
                );

                return resolve($client);
            },
            function (Throwable $_) use ($client, $candidates, $index, $timeoutSeconds): PromiseInterface {
                $client->close();

                return $this->tryDirectCandidates($candidates, $index + 1, $timeoutSeconds);
            },
        );
    }
}
