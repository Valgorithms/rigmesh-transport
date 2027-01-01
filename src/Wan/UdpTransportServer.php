<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\FrameExchange;

/**
 * Single-socket multiplexed encrypted UDP server supporting:
 * - 0x01: Mutual Ed25519+X25519 handshake with 64-packet UDP anti-replay window
 * - 0x02: Encrypted RM01 RPC frame request/response
 * - 0x03/0x04: Hole-punch / RTT probe ping-pong
 * - 0x05: Fire-and-forget encrypted datagrams (for media/input streams)
 * - Optional RFC 5389 STUN Binding responder on the same socket
 *
 * Uses a direct non-blocking stream_socket_recvfrom/sendto batch-drain loop (up to
 * MAX_PACKETS_PER_TICK packets per event-loop tick) instead of React\Datagram\Socket
 * so high-rate video/input bursts never build unbounded receive queue lag.
 *
 * Does NOT bind a socket until listen() is explicitly called.
 */
final class UdpTransportServer
{
    public const int PKT_HANDSHAKE = 0x01;
    public const int PKT_RPC = 0x02;
    public const int PKT_PROBE = 0x03;
    public const int PKT_PROBE_ACK = 0x04;
    public const int PKT_DATAGRAM = 0x05;
    public const int DEFAULT_SOCKET_BUFFER_BYTES = 4_194_304;
    public const int DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS = 90;
    public const int MAX_PACKETS_PER_TICK = 256;
    public const int MAX_PROBE_PAYLOAD_BYTES = 64;

    private readonly LoopInterface $loop;
    private readonly FrameCodec $codec;

    /** @var resource|null */
    private $rawResource = null;

    private ?string $localAddress = null;
    private ?string $currentRequestSessionToken = null;

    /** @var callable(Frame, string): (Frame|PromiseInterface<Frame>) */
    private $handler;

    /** @var (callable(string, string): void)|null */
    private $datagramHandler;

    /** @var (callable(list<array{payload: string, peer_id: string}>): void)|null */
    private $datagramBatchHandler;

    /** @var array<string, array{session: SecureSession, peer_address: string, last_activity_unix: int}> raw 16-byte token => state */
    private array $sessions = [];

    /**
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $handler receives ($frame, $remotePeerId)
     * @param (callable(string, string): void)|null $datagramHandler receives ($payload, $remotePeerId)
     * @param (callable(list<array{payload: string, peer_id: string}>): void)|null $datagramBatchHandler receives consecutive datagram batch
     */
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        callable $handler,
        ?LoopInterface $loop = null,
        ?FrameCodec $codec = null,
        ?callable $datagramHandler = null,
        private readonly bool $enableStunResponder = false,
        ?callable $datagramBatchHandler = null,
    ) {
        $this->handler = $handler;
        $this->datagramHandler = $datagramHandler;
        $this->datagramBatchHandler = $datagramBatchHandler;
        $this->loop = $loop ?? Loop::get();
        $this->codec = $codec ?? new FrameCodec();
    }

    /**
     * Raise UDP socket receive/send buffer sizes (Windows defaults to ~64 KB, which drops
     * multi-fragment video keyframes). Leaves the underlying stream open.
     *
     * @return array{rcvbuf: ?int, sndbuf: ?int}
     */
    public static function configureSocketBuffers(mixed $resource, int $bufferBytes = self::DEFAULT_SOCKET_BUFFER_BYTES): array
    {
        if (
            !is_resource($resource)
            || !function_exists('socket_import_stream')
            || !function_exists('socket_set_option')
        ) {
            return ['rcvbuf' => null, 'sndbuf' => null];
        }
        $target = max(65_536, $bufferBytes);
        $sock = @socket_import_stream($resource);
        if ($sock === false) {
            return ['rcvbuf' => null, 'sndbuf' => null];
        }
        @socket_set_option($sock, SOL_SOCKET, SO_RCVBUF, $target);
        @socket_set_option($sock, SOL_SOCKET, SO_SNDBUF, $target);
        $rcv = function_exists('socket_get_option') ? @socket_get_option($sock, SOL_SOCKET, SO_RCVBUF) : false;
        $snd = function_exists('socket_get_option') ? @socket_get_option($sock, SOL_SOCKET, SO_SNDBUF) : false;
        unset($sock);

        return [
            'rcvbuf' => is_int($rcv) ? $rcv : null,
            'sndbuf' => is_int($snd) ? $snd : null,
        ];
    }

    public static function sanitizeAddress(string|false $address): ?string
    {
        if ($address === false || $address === '') {
            return null;
        }
        $pos = strrpos($address, ':');
        if ($pos !== false && strpos($address, ':') < $pos && $address[0] !== '[') {
            $host = substr($address, 0, $pos);
            $port = substr($address, $pos + 1);

            return "[{$host}]:{$port}";
        }

        return $address;
    }

    public function listen(string $uri = '127.0.0.1:0'): string
    {
        $bind = 'udp://' . preg_replace('#^udp://#i', '', $uri);
        $errno = 0;
        $errstr = '';
        $resource = @stream_socket_server($bind, $errno, $errstr, STREAM_SERVER_BIND);
        if (!is_resource($resource)) {
            throw new RuntimeException("Unable to bind UDP server socket: {$errstr} ({$errno})");
        }
        self::configureSocketBuffers($resource);
        @stream_set_blocking($resource, false);
        $this->rawResource = $resource;
        $this->localAddress = self::sanitizeAddress(@stream_socket_get_name($resource, false));

        $this->loop->addReadStream($resource, function (): void {
            $this->drainIncomingPackets();
        });

        return (string) ($this->localAddress ?? '');
    }

    public function address(): ?string
    {
        return $this->localAddress;
    }

    /**
     * Push a fire-and-forget encrypted datagram to an active authenticated peer session.
     */
    public function sendDatagram(string $sessionToken, string $payload): bool
    {
        if (!is_resource($this->rawResource)) {
            return false;
        }
        $entry = $this->sessions[$sessionToken] ?? null;
        if ($entry === null) {
            return false;
        }
        if (!$this->trustStore->isTrusted($entry['session']->remotePeerId)) {
            unset($this->sessions[$sessionToken]);

            return false;
        }

        $packet = chr(self::PKT_DATAGRAM) . $sessionToken . $entry['session']->encrypt($payload);

        return $this->sendRaw($packet, $entry['peer_address']);
    }

    /**
     * Push a burst of fire-and-forget encrypted datagrams (e.g., all fragments of one video frame),
     * verifying peer trust and precomputing the packet prefix once per frame.
     *
     * @param list<string> $payloads
     */
    public function sendDatagrams(string $sessionToken, array $payloads): int
    {
        $resource = $this->rawResource;
        if (!is_resource($resource) || $payloads === []) {
            return 0;
        }
        $entry = $this->sessions[$sessionToken] ?? null;
        if ($entry === null) {
            return 0;
        }
        $session = $entry['session'];
        if (!$this->trustStore->isTrusted($session->remotePeerId)) {
            unset($this->sessions[$sessionToken]);

            return 0;
        }

        $prefix = chr(self::PKT_DATAGRAM) . $sessionToken;
        $peerAddress = $entry['peer_address'];
        $sent = 0;
        foreach ($payloads as $payload) {
            $written = @stream_socket_sendto($resource, $prefix . $session->encrypt($payload), 0, $peerAddress);
            if (is_int($written) && $written > 0) {
                $sent++;
            }
        }

        return $sent;
    }

    /**
     * Return the raw 16-byte UDP session token of the currently executing synchronous RPC handler.
     */
    public function currentRequestSessionToken(): ?string
    {
        return $this->currentRequestSessionToken;
    }

    public function removeSession(string $sessionToken): void
    {
        unset($this->sessions[$sessionToken]);
    }

    public function pruneStaleSessions(
        int $maxIdleSeconds = self::DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS,
        ?int $nowUnix = null,
    ): int {
        $now = $nowUnix ?? time();
        $removed = 0;
        foreach ($this->sessions as $token => $entry) {
            if (
                !$this->trustStore->isTrusted($entry['session']->remotePeerId)
                || ($now - $entry['last_activity_unix']) > $maxIdleSeconds
            ) {
                unset($this->sessions[$token]);
                $removed++;
            }
        }

        return $removed;
    }

    /**
     * @return list<string> active session tokens (raw 16-byte strings)
     */
    public function activeSessionTokens(): array
    {
        $out = [];
        foreach ($this->sessions as $token => $entry) {
            if ($this->trustStore->isTrusted($entry['session']->remotePeerId)) {
                $out[] = (string) $token;
            }
        }

        return $out;
    }

    public function close(): void
    {
        $this->sessions = [];
        $this->currentRequestSessionToken = null;
        $this->localAddress = null;
        if (is_resource($this->rawResource)) {
            $resource = $this->rawResource;
            $this->rawResource = null;
            $this->loop->removeReadStream($resource);
            @fclose($resource);
        } else {
            $this->rawResource = null;
        }
    }

    private function sendRaw(string $packet, string $peerAddress): bool
    {
        if (!is_resource($this->rawResource)) {
            return false;
        }
        $written = @stream_socket_sendto($this->rawResource, $packet, 0, $peerAddress);

        return is_int($written) && $written > 0;
    }

    private function drainIncomingPackets(): void
    {
        /** @var list<array{payload: string, peer_id: string}> $datagramBatch */
        $datagramBatch = [];

        for ($i = 0; $i < self::MAX_PACKETS_PER_TICK; $i++) {
            $resource = $this->rawResource;
            if (!is_resource($resource)) {
                break;
            }
            $peerAddress = '';
            $data = @stream_socket_recvfrom($resource, 65536, 0, $peerAddress);
            if (!is_string($data) || $data === '') {
                break;
            }
            $sanitized = self::sanitizeAddress($peerAddress);
            if ($sanitized === null) {
                continue;
            }
            $this->handlePacket($data, $sanitized, $datagramBatch);
        }

        $this->flushDatagramBatch($datagramBatch);
    }

    /**
     * @param list<array{payload: string, peer_id: string}> $datagramBatch
     */
    private function flushDatagramBatch(array &$datagramBatch): void
    {
        if ($datagramBatch === []) {
            return;
        }
        $batch = $datagramBatch;
        $datagramBatch = [];

        if ($this->datagramBatchHandler !== null) {
            ($this->datagramBatchHandler)($batch);

            return;
        }
        if ($this->datagramHandler !== null) {
            foreach ($batch as $item) {
                ($this->datagramHandler)($item['payload'], $item['peer_id']);
            }
        }
    }

    /**
     * @param list<array{payload: string, peer_id: string}> $datagramBatch
     */
    private function handlePacket(string $data, string $peerAddress, array &$datagramBatch): void
    {
        if ($data === '' || !is_resource($this->rawResource)) {
            return;
        }

        if ($this->enableStunResponder && StunCodec::isBindingRequest($data)) {
            $this->flushDatagramBatch($datagramBatch);
            try {
                $decoded = StunCodec::decode($data);
                [$host, $port] = StunCodec::splitHostPort($peerAddress);
                $response = StunCodec::encodeBindingResponse($decoded['transaction_id'], $host, $port, useXor: true);
                $this->sendRaw($response, $peerAddress);
            } catch (Throwable) {
            }

            return;
        }

        $type = ord($data[0]);

        if ($type === self::PKT_PROBE) {
            if (strlen($data) <= 1 + self::MAX_PROBE_PAYLOAD_BYTES) {
                $this->sendRaw(chr(self::PKT_PROBE_ACK) . substr($data, 1), $peerAddress);
            }

            return;
        }

        if ($type === self::PKT_HANDSHAKE) {
            $this->flushDatagramBatch($datagramBatch);
            $this->handleHandshake(substr($data, 1), $peerAddress);

            return;
        }

        if ($type !== self::PKT_RPC && $type !== self::PKT_DATAGRAM) {
            return;
        }
        if (strlen($data) <= 17) {
            return;
        }

        $token = substr($data, 1, 16);
        $entry = $this->sessions[$token] ?? null;
        if ($entry === null) {
            return;
        }

        $session = $entry['session'];
        if (!$this->trustStore->isTrusted($session->remotePeerId)) {
            unset($this->sessions[$token]);

            return;
        }

        try {
            $plaintext = $session->decrypt(substr($data, 17));
        } catch (Throwable) {
            return;
        }

        // Update observed peer address only after AEAD authentication succeeds (NAT rebinding safe).
        $this->sessions[$token]['peer_address'] = $peerAddress;
        $this->sessions[$token]['last_activity_unix'] = time();

        if ($type === self::PKT_DATAGRAM) {
            if ($this->datagramBatchHandler !== null || $this->datagramHandler !== null) {
                $datagramBatch[] = [
                    'payload' => $plaintext,
                    'peer_id' => $session->remotePeerId,
                ];
            }

            return;
        }

        $this->flushDatagramBatch($datagramBatch);

        try {
            $innerFrame = $this->codec->decodeSingle($plaintext);
        } catch (Throwable) {
            return;
        }

        $reqId = $innerFrame->header['req_id'] ?? null;
        $remotePeerId = $session->remotePeerId;

        try {
            $this->currentRequestSessionToken = $token;
            $promise = FrameExchange::invoke(
                fn (Frame $f) => ($this->handler)($f, $remotePeerId),
                $innerFrame,
            );
        } finally {
            $this->currentRequestSessionToken = null;
        }

        $promise->then(
            function (Frame $reply) use ($token, $session, $reqId): void {
                if (!is_resource($this->rawResource) || !isset($this->sessions[$token])) {
                    return;
                }
                if (!$this->trustStore->isTrusted($session->remotePeerId)) {
                    unset($this->sessions[$token]);

                    return;
                }
                $header = $reply->header;
                if ($reqId !== null && !isset($header['req_id'])) {
                    $header['req_id'] = $reqId;
                }
                $wire = $this->codec->encode(new Frame($header, $reply->payload));
                $this->sendRaw(chr(self::PKT_RPC) . $token . $session->encrypt($wire), $this->sessions[$token]['peer_address']);
            },
            function (Throwable $e) use ($token, $session, $reqId): void {
                if (!is_resource($this->rawResource) || !isset($this->sessions[$token])) {
                    return;
                }
                if (!$this->trustStore->isTrusted($session->remotePeerId)) {
                    unset($this->sessions[$token]);

                    return;
                }
                $header = ['error' => PrivacySanitizer::sanitizeString($e->getMessage())];
                if ($reqId !== null) {
                    $header['req_id'] = $reqId;
                }
                $wire = $this->codec->encode(new Frame($header));
                $this->sendRaw(chr(self::PKT_RPC) . $token . $session->encrypt($wire), $this->sessions[$token]['peer_address']);
            },
        );
    }

    private function handleHandshake(string $body, string $peerAddress): void
    {
        if (!is_resource($this->rawResource)) {
            return;
        }

        try {
            /** @var array<string, mixed> $msg */
            $msg = json_decode($body, true, 16, JSON_THROW_ON_ERROR);
            $clientHello = $msg['client_hello'] ?? null;
            if (!is_array($clientHello)) {
                throw new RuntimeException('Missing client_hello in UDP handshake.');
            }
            $this->pruneStaleSessions();
            $handshake = new SessionHandshake($this->identity, $this->trustStore, isServer: true);
            $session = $handshake->complete($clientHello, allowOutOfOrderWindow: true);
            $token = random_bytes(16);
            $this->sessions[$token] = [
                'session' => $session,
                'peer_address' => $peerAddress,
                'last_activity_unix' => time(),
            ];
            $reply = json_encode([
                'server_hello' => $handshake->createHello(),
                'session_token' => base64_encode($token),
            ], JSON_THROW_ON_ERROR);
            $this->sendRaw(chr(self::PKT_HANDSHAKE) . $reply, $peerAddress);
        } catch (Throwable $e) {
            $err = json_encode(['error' => PrivacySanitizer::sanitizeString($e->getMessage())], JSON_THROW_ON_ERROR);
            $this->sendRaw(chr(self::PKT_HANDSHAKE) . $err, $peerAddress);
        }
    }
}
