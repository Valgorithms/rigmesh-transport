<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use React\Datagram\Socket;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;

/**
 * Minimal RFC 5389 STUN client using an unconnected UDP socket (Windows WSAECONNRESET-safe
 * and zero blocking DNS lookups for numeric IP endpoints).
 */
final class StunClient
{
    private readonly LoopInterface $loop;

    public function __construct(?LoopInterface $loop = null)
    {
        $this->loop = $loop ?? Loop::get();
    }

    /**
     * @return PromiseInterface<array{address: string, port: int, rtt_ms: float}>
     */
    public function discover(
        string $stunServerAddress,
        float $timeoutSeconds = 2.0,
        string $bindUri = '127.0.0.1:0',
    ): PromiseInterface {
        $deferred = new Deferred();
        $target = StunCodec::normalizeEndpoint($stunServerAddress);
        $bind = 'udp://' . preg_replace('#^udp://#i', '', $bindUri);

        $errno = 0;
        $errstr = '';
        $resource = @stream_socket_server($bind, $errno, $errstr, STREAM_SERVER_BIND);
        if (!is_resource($resource)) {
            $deferred->reject(new RuntimeException("Unable to bind UDP socket for STUN: {$errstr} ({$errno})"));

            return $deferred->promise();
        }

        $socket = new Socket($this->loop, $resource);
        $txId = random_bytes(12);
        $startNs = hrtime(true);
        $settled = false;

        $timer = $this->loop->addTimer($timeoutSeconds, static function () use ($deferred, $socket, &$settled): void {
            if (!$settled) {
                $settled = true;
                $socket->close();
                $deferred->reject(new RuntimeException('STUN discovery timed out.'));
            }
        });

        $socket->on('message', function (string $data) use ($txId, $startNs, $deferred, $socket, $timer, &$settled): void {
            if ($settled) {
                return;
            }
            try {
                $decoded = StunCodec::decode($data);
            } catch (Throwable) {
                return;
            }
            if ($decoded['type'] !== StunCodec::TYPE_BINDING_RESPONSE || !hash_equals($txId, $decoded['transaction_id'])) {
                return;
            }
            if ($decoded['mapped_address'] === null || $decoded['mapped_port'] === null) {
                $settled = true;
                $this->loop->cancelTimer($timer);
                $socket->close();
                $deferred->reject(new RuntimeException('STUN response missing mapped address attribute.'));

                return;
            }

            $rttMs = (hrtime(true) - $startNs) / 1_000_000.0;
            $settled = true;
            $this->loop->cancelTimer($timer);
            $socket->close();
            $deferred->resolve([
                'address' => $decoded['mapped_address'],
                'port' => $decoded['mapped_port'],
                'rtt_ms' => $rttMs,
            ]);
        });

        // Ignore transient ICMP unreachable errors on unconnected UDP sockets; timeout resolves failure.
        $socket->on('error', static function (Throwable $_): void {
        });

        $socket->send(StunCodec::encodeBindingRequest($txId), $target);

        return $deferred->promise();
    }
}
