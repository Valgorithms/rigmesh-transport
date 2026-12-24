<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\EventLoop\TimerInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\LinkInfo;
use Valgorithms\Rigmesh\Transport\TransportInterface;

use function React\Promise\reject;
use function React\Promise\resolve;

/**
 * Encrypted UDP client using an unconnected non-blocking socket with a direct batch-drain
 * read loop (up to MAX_PACKETS_PER_TICK packets/tick) for cross-OS safety (avoids Windows
 * WSAECONNRESET exceptions on unreachable peers) and a 64-packet anti-replay window.
 */
final class UdpTransportClient implements TransportInterface
{
    private readonly LoopInterface $loop;
    private readonly FrameCodec $codec;
    private readonly string $targetEndpoint;

    /** @var resource|null */
    private $rawResource = null;

    private ?SecureSession $session = null;
    private ?string $sessionToken = null;
    private ?SessionHandshake $pendingHandshake = null;

    /** @var Deferred<void>|null */
    private ?Deferred $handshakeDeferred = null;
    private ?TimerInterface $handshakeTimer = null;

    private int $nextReqId = 1;

    /** @var array<int, array{deferred: Deferred<Frame>, timer: TimerInterface}> */
    private array $pendingRpcs = [];

    /** @var array<string, array{deferred: Deferred<float>, timer: TimerInterface, start_ns: int}> */
    private array $pendingProbes = [];

    /** @var (callable(string): void)|null */
    private $datagramListener = null;

    public function __construct(
        string $peerEndpoint,
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly float $timeoutSeconds = 3.0,
        ?LoopInterface $loop = null,
        ?FrameCodec $codec = null,
        private readonly string $bindUri = '127.0.0.1:0',
        private readonly NetworkScope $networkScope = NetworkScope::WanDirect,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly ?LinkInfo $linkInfoOverride = null,
    ) {
        $this->targetEndpoint = StunCodec::normalizeEndpoint($peerEndpoint);
        $this->loop = $loop ?? Loop::get();
        $this->codec = $codec ?? new FrameCodec();
    }

    public function name(): string
    {
        return 'udp';
    }

    public function linkInfo(): LinkInfo
    {
        return $this->linkInfoOverride ?? new LinkInfo(
            kind: 'udp',
            provenance: Provenance::Measured,
            osEnv: $this->osEnv,
            networkScope: $this->networkScope,
        );
    }

    /**
     * @param callable(string): void $listener
     */
    public function onDatagram(callable $listener): void
    {
        $this->datagramListener = $listener;
    }

    /**
     * Send a lightweight hole-punch/RTT probe packet (0x03) and wait for echo (0x04).
     *
     * @return PromiseInterface<float> measured RTT in milliseconds
     */
    public function probeRttMs(float $timeoutSeconds = 1.0): PromiseInterface
    {
        try {
            $resource = $this->ensureSocket();
        } catch (Throwable $e) {
            return reject($e);
        }

        $nonce = random_bytes(8);
        $nonceKey = bin2hex($nonce);
        $deferred = new Deferred();
        $timer = $this->loop->addTimer($timeoutSeconds, function () use ($nonceKey): void {
            $pending = $this->pendingProbes[$nonceKey] ?? null;
            if ($pending !== null) {
                unset($this->pendingProbes[$nonceKey]);
                $pending['deferred']->reject(new RuntimeException('UDP probe timed out.'));
            }
        });

        $this->pendingProbes[$nonceKey] = [
            'deferred' => $deferred,
            'timer' => $timer,
            'start_ns' => hrtime(true),
        ];
        @stream_socket_sendto($resource, chr(UdpTransportServer::PKT_PROBE) . $nonce, 0, $this->targetEndpoint);

        return $deferred->promise();
    }

    /**
     * @return PromiseInterface<Frame>
     */
    public function sendFrame(Frame $frame): PromiseInterface
    {
        return $this->ensureSession()->then(function () use ($frame): PromiseInterface {
            $resource = $this->rawResource;
            $session = $this->session;
            $token = $this->sessionToken;
            if (!is_resource($resource) || $session === null || $token === null) {
                return reject(new RuntimeException('UDP session closed before sending frame.'));
            }

            $reqId = $this->nextReqId++;
            $deferred = new Deferred();
            $timer = $this->loop->addTimer($this->timeoutSeconds, function () use ($reqId): void {
                $pending = $this->pendingRpcs[$reqId] ?? null;
                if ($pending !== null) {
                    unset($this->pendingRpcs[$reqId]);
                    $pending['deferred']->reject(new RuntimeException('UDP transport request timed out.'));
                }
            });

            $this->pendingRpcs[$reqId] = ['deferred' => $deferred, 'timer' => $timer];
            $innerWire = $this->codec->encode(new Frame([...$frame->header, 'req_id' => $reqId], $frame->payload));
            @stream_socket_sendto(
                $resource,
                chr(UdpTransportServer::PKT_RPC) . $token . $session->encrypt($innerWire),
                0,
                $this->targetEndpoint,
            );

            return $deferred->promise();
        });
    }

    /**
     * Send a fire-and-forget encrypted datagram (no RPC reply wait).
     * Synchronous fast-path when the encrypted session is already established.
     *
     * @return PromiseInterface<void>
     */
    public function sendDatagram(string $payload): PromiseInterface
    {
        if (
            $this->session !== null
            && $this->sessionToken !== null
            && is_resource($this->rawResource)
        ) {
            $packet = chr(UdpTransportServer::PKT_DATAGRAM) . $this->sessionToken . $this->session->encrypt($payload);
            @stream_socket_sendto($this->rawResource, $packet, 0, $this->targetEndpoint);

            return resolve(null);
        }

        return $this->ensureSession()->then(function () use ($payload): void {
            if (!is_resource($this->rawResource) || $this->session === null || $this->sessionToken === null) {
                throw new RuntimeException('UDP session closed before sending datagram.');
            }
            $packet = chr(UdpTransportServer::PKT_DATAGRAM) . $this->sessionToken . $this->session->encrypt($payload);
            @stream_socket_sendto($this->rawResource, $packet, 0, $this->targetEndpoint);
        });
    }

    public function close(): void
    {
        if ($this->handshakeTimer !== null) {
            $this->loop->cancelTimer($this->handshakeTimer);
            $this->handshakeTimer = null;
        }
        if ($this->handshakeDeferred !== null) {
            $d = $this->handshakeDeferred;
            $this->handshakeDeferred = null;
            $d->reject(new RuntimeException('UDP transport closed during handshake.'));
        }
        foreach ($this->pendingRpcs as $reqId => $pending) {
            unset($this->pendingRpcs[$reqId]);
            $this->loop->cancelTimer($pending['timer']);
            $pending['deferred']->reject(new RuntimeException('UDP transport closed.'));
        }
        foreach ($this->pendingProbes as $key => $pending) {
            unset($this->pendingProbes[$key]);
            $this->loop->cancelTimer($pending['timer']);
            $pending['deferred']->reject(new RuntimeException('UDP transport closed.'));
        }
        $this->session = null;
        $this->sessionToken = null;
        $this->pendingHandshake = null;
        if (is_resource($this->rawResource)) {
            $resource = $this->rawResource;
            $this->rawResource = null;
            $this->loop->removeReadStream($resource);
            @fclose($resource);
        } else {
            $this->rawResource = null;
        }
    }

    /**
     * @return PromiseInterface<void>
     */
    private function ensureSession(): PromiseInterface
    {
        if ($this->session !== null && $this->sessionToken !== null) {
            return resolve(null);
        }
        if ($this->handshakeDeferred !== null) {
            return $this->handshakeDeferred->promise();
        }

        try {
            $resource = $this->ensureSocket();
        } catch (Throwable $e) {
            return reject($e);
        }

        $handshake = new SessionHandshake($this->identity, $this->trustStore, isServer: false);
        $this->pendingHandshake = $handshake;
        $deferred = new Deferred();
        $this->handshakeDeferred = $deferred;

        $this->handshakeTimer = $this->loop->addTimer($this->timeoutSeconds, function (): void {
            $d = $this->handshakeDeferred;
            $this->handshakeDeferred = null;
            $this->handshakeTimer = null;
            $this->pendingHandshake = null;
            $d?->reject(new RuntimeException('UDP handshake timed out.'));
        });

        $payload = json_encode(['client_hello' => $handshake->createHello()], JSON_THROW_ON_ERROR);
        @stream_socket_sendto($resource, chr(UdpTransportServer::PKT_HANDSHAKE) . $payload, 0, $this->targetEndpoint);

        return $deferred->promise();
    }

    /**
     * @return resource
     */
    private function ensureSocket()
    {
        if (is_resource($this->rawResource)) {
            return $this->rawResource;
        }

        $bind = 'udp://' . preg_replace('#^udp://#i', '', $this->bindUri);
        $errno = 0;
        $errstr = '';
        $resource = @stream_socket_server($bind, $errno, $errstr, STREAM_SERVER_BIND);
        if (!is_resource($resource)) {
            throw new RuntimeException("Unable to bind UDP client socket: {$errstr} ({$errno})");
        }
        UdpTransportServer::configureSocketBuffers($resource);
        @stream_set_blocking($resource, false);
        $this->rawResource = $resource;

        $this->loop->addReadStream($resource, function (): void {
            $this->drainIncomingPackets();
        });

        return $resource;
    }

    private function drainIncomingPackets(): void
    {
        for ($i = 0; $i < UdpTransportServer::MAX_PACKETS_PER_TICK; $i++) {
            $resource = $this->rawResource;
            if (!is_resource($resource)) {
                return;
            }
            $peerAddress = '';
            $data = @stream_socket_recvfrom($resource, 65536, 0, $peerAddress);
            if (!is_string($data) || $data === '') {
                return;
            }
            $this->handlePacket($data);
        }
    }

    private function handlePacket(string $data): void
    {
        if ($data === '') {
            return;
        }
        $type = ord($data[0]);
        $body = substr($data, 1);

        if ($type === UdpTransportServer::PKT_PROBE_ACK) {
            $key = bin2hex($body);
            $pending = $this->pendingProbes[$key] ?? null;
            if ($pending !== null) {
                unset($this->pendingProbes[$key]);
                $this->loop->cancelTimer($pending['timer']);
                $pending['deferred']->resolve((hrtime(true) - $pending['start_ns']) / 1_000_000.0);
            }

            return;
        }

        if ($type === UdpTransportServer::PKT_HANDSHAKE) {
            $this->handleHandshakeReply($body);

            return;
        }

        if (($type !== UdpTransportServer::PKT_RPC && $type !== UdpTransportServer::PKT_DATAGRAM) || strlen($body) <= 16) {
            return;
        }
        if ($this->session === null || $this->sessionToken === null) {
            return;
        }

        $token = substr($body, 0, 16);
        if (!hash_equals($this->sessionToken, $token)) {
            return;
        }

        try {
            $plaintext = $this->session->decrypt(substr($body, 16));
        } catch (Throwable) {
            return;
        }

        if ($type === UdpTransportServer::PKT_DATAGRAM) {
            if ($this->datagramListener !== null) {
                ($this->datagramListener)($plaintext);
            }

            return;
        }

        try {
            $reply = $this->codec->decodeSingle($plaintext);
        } catch (Throwable) {
            return;
        }

        $reqId = isset($reply->header['req_id']) ? (int) $reply->header['req_id'] : null;
        if ($reqId === null) {
            return;
        }
        $pending = $this->pendingRpcs[$reqId] ?? null;
        if ($pending === null) {
            return;
        }
        unset($this->pendingRpcs[$reqId]);
        $this->loop->cancelTimer($pending['timer']);

        if (isset($reply->header['error'])) {
            $pending['deferred']->reject(new RuntimeException((string) $reply->header['error']));

            return;
        }
        $pending['deferred']->resolve($reply);
    }

    private function handleHandshakeReply(string $body): void
    {
        $handshake = $this->pendingHandshake;
        $deferred = $this->handshakeDeferred;
        if ($handshake === null || $deferred === null) {
            return;
        }

        $this->pendingHandshake = null;
        $this->handshakeDeferred = null;
        if ($this->handshakeTimer !== null) {
            $this->loop->cancelTimer($this->handshakeTimer);
            $this->handshakeTimer = null;
        }

        try {
            /** @var array<string, mixed> $msg */
            $msg = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
            if (isset($msg['error'])) {
                throw new RuntimeException((string) $msg['error']);
            }
            $serverHello = $msg['server_hello'] ?? null;
            $tokenB64 = $msg['session_token'] ?? null;
            if (!is_array($serverHello) || !is_string($tokenB64)) {
                throw new RuntimeException('Malformed UDP handshake reply.');
            }
            $token = base64_decode($tokenB64, true);
            if (!is_string($token) || strlen($token) !== 16) {
                throw new RuntimeException('Invalid UDP session token length.');
            }
            $this->session = $handshake->complete($serverHello, allowOutOfOrderWindow: true);
            $this->sessionToken = $token;
            $deferred->resolve(null);
        } catch (Throwable $e) {
            $deferred->reject($e);
        }
    }
}
