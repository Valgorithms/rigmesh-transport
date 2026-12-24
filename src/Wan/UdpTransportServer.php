<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use React\Datagram\Socket;
use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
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

    private readonly LoopInterface $loop;
    private readonly FrameCodec $codec;
    private ?Socket $socket = null;

    /** @var resource|null */
    private $rawResource = null;

    private ?string $currentRequestSessionToken = null;

    /** @var callable(Frame, string): (Frame|PromiseInterface<Frame>) */
    private $handler;

    /** @var (callable(string, string): void)|null */
    private $datagramHandler;

    /** @var array<string, array{session: SecureSession, peer_address: string, last_activity_unix: int}> tokenHex => state */
    private array $sessions = [];

    /**
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $handler receives ($frame, $remotePeerId)
     * @param (callable(string, string): void)|null $datagramHandler receives ($payload, $remotePeerId)
     */
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        callable $handler,
        ?LoopInterface $loop = null,
        ?FrameCodec $codec = null,
        ?callable $datagramHandler = null,
        private readonly bool $enableStunResponder = false,
    ) {
        $this->handler = $handler;
        $this->datagramHandler = $datagramHandler;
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

        $socket = new Socket($this->loop, $resource);
        $socket->on('message', function (string $data, string $peerAddress): void {
            $this->handlePacket($data, $peerAddress);
        });
        $socket->on('error', static function (Throwable $_): void {
        });
        $this->socket = $socket;

        return (string) $socket->getLocalAddress();
    }

    public function address(): ?string
    {
        return $this->socket?->getLocalAddress();
    }

    /**
     * Push a fire-and-forget encrypted datagram to an active authenticated peer session.
     */
    public function sendDatagram(string $sessionToken, string $payload): bool
    {
        if ($this->socket === null) {
            return false;
        }
        $tokenKey = bin2hex($sessionToken);
        $entry = $this->sessions[$tokenKey] ?? null;
        if ($entry === null) {
            return false;
        }
        if (!$this->trustStore->isTrusted($entry['session']->remotePeerId)) {
            unset($this->sessions[$tokenKey]);

            return false;
        }

        $packet = chr(self::PKT_DATAGRAM) . $sessionToken . $entry['session']->encrypt($payload);
        if (is_resource($this->rawResource)) {
            $written = @stream_socket_sendto($this->rawResource, $packet, 0, $entry['peer_address']);

            return is_int($written) && $written > 0;
        }
        $this->socket->send($packet, $entry['peer_address']);

        return true;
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
        unset($this->sessions[bin2hex($sessionToken)]);
    }

    public function pruneStaleSessions(
        int $maxIdleSeconds = self::DEFAULT_SESSION_IDLE_TIMEOUT_SECONDS,
        ?int $nowUnix = null,
    ): int {
        $now = $nowUnix ?? time();
        $removed = 0;
        foreach ($this->sessions as $tokenHex => $entry) {
            if (
                !$this->trustStore->isTrusted($entry['session']->remotePeerId)
                || ($now - $entry['last_activity_unix']) > $maxIdleSeconds
            ) {
                unset($this->sessions[$tokenHex]);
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
        foreach ($this->sessions as $tokenHex => $entry) {
            if ($this->trustStore->isTrusted($entry['session']->remotePeerId)) {
                $raw = hex2bin($tokenHex);
                if (is_string($raw)) {
                    $out[] = $raw;
                }
            }
        }

        return $out;
    }

    public function close(): void
    {
        $this->sessions = [];
        $this->rawResource = null;
        $this->currentRequestSessionToken = null;
        if ($this->socket !== null) {
            $this->socket->close();
            $this->socket = null;
        }
    }

    private function handlePacket(string $data, string $peerAddress): void
    {
        if ($data === '' || $this->socket === null) {
            return;
        }

        if ($this->enableStunResponder && StunCodec::isBindingRequest($data)) {
            try {
                $decoded = StunCodec::decode($data);
                [$host, $port] = StunCodec::splitHostPort($peerAddress);
                $response = StunCodec::encodeBindingResponse($decoded['transaction_id'], $host, $port, useXor: true);
                $this->socket->send($response, $peerAddress);
            } catch (Throwable) {
            }

            return;
        }

        $type = ord($data[0]);
        $body = substr($data, 1);

        if ($type === self::PKT_PROBE) {
            $this->socket->send(chr(self::PKT_PROBE_ACK) . $body, $peerAddress);

            return;
        }

        if ($type === self::PKT_HANDSHAKE) {
            $this->handleHandshake($body, $peerAddress);

            return;
        }

        if ($type !== self::PKT_RPC && $type !== self::PKT_DATAGRAM) {
            return;
        }
        if (strlen($body) <= 16) {
            return;
        }

        $token = substr($body, 0, 16);
        $tokenKey = bin2hex($token);
        $entry = $this->sessions[$tokenKey] ?? null;
        if ($entry === null) {
            return;
        }

        $session = $entry['session'];
        if (!$this->trustStore->isTrusted($session->remotePeerId)) {
            unset($this->sessions[$tokenKey]);

            return;
        }

        $ciphertext = substr($body, 16);
        try {
            $plaintext = $session->decrypt($ciphertext);
        } catch (Throwable) {
            return;
        }

        // Update observed peer address only after AEAD authentication succeeds (NAT rebinding safe).
        $this->sessions[$tokenKey]['peer_address'] = $peerAddress;
        $this->sessions[$tokenKey]['last_activity_unix'] = time();

        if ($type === self::PKT_DATAGRAM) {
            if ($this->datagramHandler !== null) {
                ($this->datagramHandler)($plaintext, $session->remotePeerId);
            }

            return;
        }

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
            function (Frame $reply) use ($token, $tokenKey, $session, $reqId): void {
                if ($this->socket === null || !isset($this->sessions[$tokenKey])) {
                    return;
                }
                if (!$this->trustStore->isTrusted($session->remotePeerId)) {
                    unset($this->sessions[$tokenKey]);

                    return;
                }
                $header = $reply->header;
                if ($reqId !== null && !isset($header['req_id'])) {
                    $header['req_id'] = $reqId;
                }
                $wire = $this->codec->encode(new Frame($header, $reply->payload));
                $this->socket->send(chr(self::PKT_RPC) . $token . $session->encrypt($wire), $this->sessions[$tokenKey]['peer_address']);
            },
            function (Throwable $e) use ($token, $tokenKey, $session, $reqId): void {
                if ($this->socket === null || !isset($this->sessions[$tokenKey])) {
                    return;
                }
                if (!$this->trustStore->isTrusted($session->remotePeerId)) {
                    unset($this->sessions[$tokenKey]);

                    return;
                }
                $header = ['error' => $e->getMessage()];
                if ($reqId !== null) {
                    $header['req_id'] = $reqId;
                }
                $wire = $this->codec->encode(new Frame($header));
                $this->socket->send(chr(self::PKT_RPC) . $token . $session->encrypt($wire), $this->sessions[$tokenKey]['peer_address']);
            },
        );
    }

    private function handleHandshake(string $body, string $peerAddress): void
    {
        if ($this->socket === null) {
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
            $this->sessions[bin2hex($token)] = [
                'session' => $session,
                'peer_address' => $peerAddress,
                'last_activity_unix' => time(),
            ];
            $reply = json_encode([
                'server_hello' => $handshake->createHello(),
                'session_token' => base64_encode($token),
            ], JSON_THROW_ON_ERROR);
            $this->socket->send(chr(self::PKT_HANDSHAKE) . $reply, $peerAddress);
        } catch (Throwable $e) {
            $err = json_encode(['error' => $e->getMessage()], JSON_THROW_ON_ERROR);
            $this->socket->send(chr(self::PKT_HANDSHAKE) . $err, $peerAddress);
        }
    }
}
