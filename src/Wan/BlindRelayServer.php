<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\IceCandidate;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;

/**
 * Self-hostable blind encrypted relay server over TCP RM01 framing.
 *
 * Security & privacy invariants:
 * - Authenticates connecting peers via Ed25519 challenge-response and derives peerId strictly
 *   from the verified public key (prevents from_peer_id spoofing).
 * - Forwards relay_forward payloads as strictly opaque binary blobs; never decrypts or inspects
 *   end-to-end encrypted traffic.
 * - Never logs or exposes peer IP addresses.
 */
final class BlindRelayServer
{
    public const string AUTH_DOMAIN = 'RIGMESH-RELAY-AUTH-V1';

    private readonly LoopInterface $loop;
    private readonly FrameCodec $codec;
    private readonly DeviceIdentity $relayIdentity;
    private ?SocketServer $server = null;

    /** @var array<string, ConnectionInterface> peerId => active connection */
    private array $connections = [];

    /** @var array<string, list<array<string, mixed>>> peerId => registered ICE candidates */
    private array $candidates = [];

    /** @var (callable(string, string, string): void)|null optional test/audit observer ($fromPeerId, $toPeerId, $opaquePayload) */
    private $forwardedObserver;

    /**
     * @param (callable(string, string, string): void)|null $onForwardedOpaque
     */
    public function __construct(
        ?DeviceIdentity $relayIdentity = null,
        ?LoopInterface $loop = null,
        ?FrameCodec $codec = null,
        ?callable $onForwardedOpaque = null,
    ) {
        $this->relayIdentity = $relayIdentity ?? DeviceIdentity::generate();
        $this->loop = $loop ?? Loop::get();
        $this->codec = $codec ?? new FrameCodec();
        $this->forwardedObserver = $onForwardedOpaque;
    }

    public function relayPeerId(): string
    {
        return $this->relayIdentity->peerId;
    }

    public function listen(string $uri = '127.0.0.1:0'): string
    {
        $server = new SocketServer($uri, [], $this->loop);
        $server->on('connection', function (ConnectionInterface $conn): void {
            $this->handleConnection($conn);
        });
        $this->server = $server;

        return (string) $server->getAddress();
    }

    public function address(): ?string
    {
        return $this->server !== null ? (string) $this->server->getAddress() : null;
    }

    public function connectedPeerCount(): int
    {
        return count($this->connections);
    }

    public function close(): void
    {
        foreach ($this->connections as $conn) {
            $conn->close();
        }
        $this->connections = [];
        $this->candidates = [];
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
    }

    private function handleConnection(ConnectionInterface $conn): void
    {
        $nonce = random_bytes(32);
        $buffer = '';
        $authedPeerId = null;

        $conn->write($this->codec->encode(new Frame([
            'op' => 'relay_challenge',
            'nonce' => base64_encode($nonce),
            'relay_peer_id' => $this->relayIdentity->peerId,
        ])));

        $conn->on('data', function (string $chunk) use ($conn, $nonce, &$buffer, &$authedPeerId): void {
            $buffer .= $chunk;
            try {
                $frames = $this->codec->drain($buffer);
            } catch (Throwable) {
                $conn->close();

                return;
            }

            foreach ($frames as $frame) {
                $op = (string) ($frame->header['op'] ?? '');
                if ($authedPeerId === null) {
                    if ($op !== 'relay_auth') {
                        $conn->end($this->codec->encode(new Frame(['op' => 'relay_auth_error', 'error' => 'relay authentication required'])));

                        return;
                    }
                    $peerId = $this->verifyAuth($frame, $nonce);
                    if ($peerId === null) {
                        $conn->end($this->codec->encode(new Frame(['op' => 'relay_auth_error', 'error' => 'invalid relay authentication signature'])));

                        return;
                    }
                    $authedPeerId = $peerId;
                    $this->connections[$peerId] = $conn;
                    $conn->write($this->codec->encode(new Frame([
                        'op' => 'relay_auth_ok',
                        'peer_id' => $peerId,
                        'relay_peer_id' => $this->relayIdentity->peerId,
                    ])));
                    continue;
                }

                $this->dispatchAuthenticated($conn, $authedPeerId, $op, $frame);
            }
        });

        $conn->on('close', function () use ($conn, &$authedPeerId): void {
            if ($authedPeerId !== null && ($this->connections[$authedPeerId] ?? null) === $conn) {
                unset($this->connections[$authedPeerId], $this->candidates[$authedPeerId]);
            }
        });
    }

    private function verifyAuth(Frame $frame, string $nonce): ?string
    {
        $edPub = base64_decode((string) ($frame->header['ed25519_pub'] ?? ''), true);
        $sig = base64_decode((string) ($frame->header['sig'] ?? ''), true);
        if (!is_string($edPub) || !is_string($sig)) {
            return null;
        }
        $transcript = self::AUTH_DOMAIN . '|' . $nonce;
        if (!DeviceIdentity::verify($transcript, $sig, $edPub)) {
            return null;
        }

        return DeviceIdentity::peerIdFromPublicKey($edPub);
    }

    private function dispatchAuthenticated(ConnectionInterface $conn, string $fromPeerId, string $op, Frame $frame): void
    {
        $reqId = $frame->header['req_id'] ?? null;

        if ($op === 'relay_register_candidates') {
            $rawCandidates = $frame->header['candidates'] ?? [];
            $validated = [];
            if (is_array($rawCandidates)) {
                foreach ($rawCandidates as $item) {
                    if (is_array($item)) {
                        $validated[] = IceCandidate::fromArray($item)->toArray();
                    }
                }
            }
            $this->candidates[$fromPeerId] = $validated;
            $reply = ['op' => 'relay_ok', 'count' => count($validated)];
            if ($reqId !== null) {
                $reply['req_id'] = $reqId;
            }
            $conn->write($this->codec->encode(new Frame($reply)));

            return;
        }

        if ($op === 'relay_get_candidates') {
            $target = (string) ($frame->header['target_peer_id'] ?? '');
            $reply = [
                'op' => 'relay_candidates',
                'target_peer_id' => $target,
                'candidates' => $this->candidates[$target] ?? [],
            ];
            if ($reqId !== null) {
                $reply['req_id'] = $reqId;
            }
            $conn->write($this->codec->encode(new Frame($reply)));

            return;
        }

        if ($op === 'relay_forward') {
            $targetPeerId = (string) ($frame->header['to_peer_id'] ?? '');
            $targetConn = $this->connections[$targetPeerId] ?? null;
            if ($targetConn === null) {
                $err = ['op' => 'relay_error', 'error' => "Target peer '{$targetPeerId}' is not connected to relay."];
                if ($reqId !== null) {
                    $err['req_id'] = $reqId;
                }
                $conn->write($this->codec->encode(new Frame($err)));

                return;
            }

            // Always stamp from_peer_id from authenticated connection identity (anti-spoofing).
            if ($this->forwardedObserver !== null) {
                ($this->forwardedObserver)($fromPeerId, $targetPeerId, $frame->payload);
            }
            $forwardHeader = [
                'op' => 'relay_forwarded',
                'from_peer_id' => $fromPeerId,
                'session_id' => (string) ($frame->header['session_id'] ?? ''),
            ];
            $targetConn->write($this->codec->encode(new Frame($forwardHeader, $frame->payload)));

            return;
        }

        $err = ['op' => 'relay_error', 'error' => "Unsupported relay op '{$op}'."];
        if ($reqId !== null) {
            $err['req_id'] = $reqId;
        }
        $conn->write($this->codec->encode(new Frame($err)));
    }
}
