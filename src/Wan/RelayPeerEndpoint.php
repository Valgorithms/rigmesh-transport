<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\IceCandidate;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\FrameExchange;

use function React\Promise\reject;

/**
 * Persistent host/responder endpoint authenticated to a BlindRelayServer.
 * Terminates end-to-end mutual Ed25519+X25519 handshakes and XChaCha20-Poly1305 AEAD sessions
 * inside opaque relay_forward envelopes so the relay never observes plaintext frames.
 */
final class RelayPeerEndpoint
{
    public const int ENV_HANDSHAKE = 0x01;
    public const int ENV_AEAD = 0x02;

    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly FrameCodec $codec;
    private ?ConnectionInterface $conn = null;
    private bool $authenticated = false;
    private int $nextReqId = 1;

    /** @var callable(Frame, string): (Frame|PromiseInterface<Frame>) */
    private $handler;

    /** @var array<string, SecureSession> "$fromPeerId|$sessionId" => end-to-end session */
    private array $sessions = [];

    /** @var array<int, Deferred<Frame>> */
    private array $pendingControl = [];

    /**
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $handler receives ($frame, $remotePeerId)
     */
    public function __construct(
        private readonly string $relayUri,
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        callable $handler,
        private readonly float $timeoutSeconds = 5.0,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?FrameCodec $codec = null,
    ) {
        $this->handler = $handler;
        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector(['dns' => false, 'timeout' => $this->timeoutSeconds], $this->loop);
        $this->codec = $codec ?? new FrameCodec();
    }

    /**
     * @param list<IceCandidate> $candidates
     * @return PromiseInterface<void>
     */
    public function connect(array $candidates = []): PromiseInterface
    {
        $deferred = new Deferred();
        $settled = false;
        $timer = $this->loop->addTimer($this->timeoutSeconds, static function () use ($deferred, &$settled): void {
            if (!$settled) {
                $settled = true;
                $deferred->reject(new RuntimeException('Relay endpoint connection timed out.'));
            }
        });

        $this->connector->connect($this->relayUri)->then(
            function (ConnectionInterface $conn) use ($candidates, $deferred, $timer, &$settled): void {
                if ($settled) {
                    $conn->close();

                    return;
                }
                $this->conn = $conn;
                $buffer = '';

                $conn->on('data', function (string $chunk) use ($conn, &$buffer, $candidates, $deferred, $timer, &$settled): void {
                    $buffer .= $chunk;
                    try {
                        $frames = $this->codec->drain($buffer);
                    } catch (Throwable $e) {
                        if (!$settled) {
                            $settled = true;
                            $this->loop->cancelTimer($timer);
                            $deferred->reject($e);
                        }
                        $conn->close();

                        return;
                    }

                    foreach ($frames as $frame) {
                        $op = (string) ($frame->header['op'] ?? '');
                        if ($op === 'relay_challenge') {
                            $nonce = base64_decode((string) ($frame->header['nonce'] ?? ''), true);
                            if (!is_string($nonce)) {
                                if (!$settled) {
                                    $settled = true;
                                    $this->loop->cancelTimer($timer);
                                    $deferred->reject(new RuntimeException('Malformed relay challenge.'));
                                }
                                $conn->close();

                                return;
                            }
                            $sig = $this->identity->sign(BlindRelayServer::AUTH_DOMAIN . '|' . $nonce);
                            $conn->write($this->codec->encode(new Frame([
                                'op' => 'relay_auth',
                                'ed25519_pub' => base64_encode($this->identity->publicKey),
                                'sig' => base64_encode($sig),
                            ])));
                            continue;
                        }

                        if ($op === 'relay_auth_error') {
                            if (!$settled) {
                                $settled = true;
                                $this->loop->cancelTimer($timer);
                                $deferred->reject(new RuntimeException((string) ($frame->header['error'] ?? 'relay auth failed')));
                            }
                            $conn->close();

                            return;
                        }

                        if ($op === 'relay_auth_ok') {
                            $this->authenticated = true;
                            if ($candidates === []) {
                                if (!$settled) {
                                    $settled = true;
                                    $this->loop->cancelTimer($timer);
                                    $deferred->resolve(null);
                                }
                                continue;
                            }
                            $this->registerCandidates($candidates)->then(
                                function () use ($deferred, $timer, &$settled): void {
                                    if (!$settled) {
                                        $settled = true;
                                        $this->loop->cancelTimer($timer);
                                        $deferred->resolve(null);
                                    }
                                },
                                function (Throwable $e) use ($deferred, $timer, &$settled): void {
                                    if (!$settled) {
                                        $settled = true;
                                        $this->loop->cancelTimer($timer);
                                        $deferred->reject($e);
                                    }
                                },
                            );
                            continue;
                        }

                        if ($op === 'relay_forwarded') {
                            $this->handleForwarded($frame);
                            continue;
                        }

                        $reqId = isset($frame->header['req_id']) ? (int) $frame->header['req_id'] : null;
                        if ($reqId !== null && isset($this->pendingControl[$reqId])) {
                            $ctrl = $this->pendingControl[$reqId];
                            unset($this->pendingControl[$reqId]);
                            if ($op === 'relay_error') {
                                $ctrl->reject(new RuntimeException((string) ($frame->header['error'] ?? 'relay error')));
                            } else {
                                $ctrl->resolve($frame);
                            }
                        }
                    }
                });

                $conn->on('error', function (Throwable $e) use ($deferred, $timer, &$settled): void {
                    if (!$settled) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $deferred->reject($e);
                    }
                });

                $conn->on('close', function () use ($deferred, $timer, &$settled): void {
                    $this->authenticated = false;
                    $this->conn = null;
                    if (!$settled) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $deferred->reject(new RuntimeException('Relay connection closed before authentication completed.'));
                    }
                    foreach ($this->pendingControl as $id => $d) {
                        unset($this->pendingControl[$id]);
                        $d->reject(new RuntimeException('Relay connection closed.'));
                    }
                });
            },
            function (Throwable $e) use ($deferred, $timer, &$settled): void {
                if (!$settled) {
                    $settled = true;
                    $this->loop->cancelTimer($timer);
                    $deferred->reject($e);
                }
            },
        );

        return $deferred->promise();
    }

    /**
     * @param list<IceCandidate> $candidates
     * @return PromiseInterface<void>
     */
    public function registerCandidates(array $candidates): PromiseInterface
    {
        if ($this->conn === null || !$this->authenticated) {
            return reject(new RuntimeException('Relay endpoint is not authenticated.'));
        }
        $reqId = $this->nextReqId++;
        $deferred = new Deferred();
        $this->pendingControl[$reqId] = $deferred;

        $serialized = array_map(static fn (IceCandidate $c): array => $c->toArray(), $candidates);
        $this->conn->write($this->codec->encode(new Frame([
            'op' => 'relay_register_candidates',
            'req_id' => $reqId,
            'candidates' => $serialized,
        ])));

        return $deferred->promise()->then(static function (): void {
        });
    }

    /**
     * @return PromiseInterface<list<IceCandidate>>
     */
    public function getCandidates(string $targetPeerId): PromiseInterface
    {
        if ($this->conn === null || !$this->authenticated) {
            return reject(new RuntimeException('Relay endpoint is not authenticated.'));
        }
        $reqId = $this->nextReqId++;
        $deferred = new Deferred();
        $this->pendingControl[$reqId] = $deferred;

        $this->conn->write($this->codec->encode(new Frame([
            'op' => 'relay_get_candidates',
            'req_id' => $reqId,
            'target_peer_id' => $targetPeerId,
        ])));

        return $deferred->promise()->then(static function (Frame $reply): array {
            $out = [];
            $raw = $reply->header['candidates'] ?? [];
            if (is_array($raw)) {
                foreach ($raw as $item) {
                    if (is_array($item)) {
                        $out[] = IceCandidate::fromArray($item);
                    }
                }
            }

            return $out;
        });
    }

    public function close(): void
    {
        $this->sessions = [];
        $this->authenticated = false;
        if ($this->conn !== null) {
            $this->conn->close();
            $this->conn = null;
        }
    }

    private function handleForwarded(Frame $frame): void
    {
        if ($this->conn === null || $frame->payload === '') {
            return;
        }

        $fromPeerId = (string) ($frame->header['from_peer_id'] ?? '');
        $sessionId = (string) ($frame->header['session_id'] ?? '');
        $sessionKey = $fromPeerId . '|' . $sessionId;
        $envType = ord($frame->payload[0]);
        $envBody = substr($frame->payload, 1);

        if ($envType === self::ENV_HANDSHAKE) {
            try {
                /** @var array<string, mixed> $msg */
                $msg = json_decode($envBody, true, 16, JSON_THROW_ON_ERROR);
                $clientHello = $msg['client_hello'] ?? null;
                if (!is_array($clientHello)) {
                    throw new RuntimeException('Missing client_hello in relayed handshake.');
                }
                $handshake = new SessionHandshake($this->identity, $this->trustStore, isServer: true);
                $session = $handshake->complete($clientHello);
                if ($session->remotePeerId !== $fromPeerId) {
                    throw new RuntimeException('Relayed handshake peer identity mismatch.');
                }
                $this->sessions[$sessionKey] = $session;
                $reply = json_encode(['server_hello' => $handshake->createHello()], JSON_THROW_ON_ERROR);
                $this->sendOpaque($fromPeerId, $sessionId, chr(self::ENV_HANDSHAKE) . $reply);
            } catch (Throwable $e) {
                $err = json_encode(['error' => $e->getMessage()], JSON_THROW_ON_ERROR);
                $this->sendOpaque($fromPeerId, $sessionId, chr(self::ENV_HANDSHAKE) . $err);
            }

            return;
        }

        if ($envType !== self::ENV_AEAD) {
            return;
        }

        $session = $this->sessions[$sessionKey] ?? null;
        if ($session === null) {
            return;
        }
        if (!$this->trustStore->isTrusted($session->remotePeerId)) {
            unset($this->sessions[$sessionKey]);

            return;
        }

        try {
            $plainWire = $session->decrypt($envBody);
            $innerFrame = $this->codec->decodeSingle($plainWire);
        } catch (Throwable) {
            return;
        }

        $reqId = $innerFrame->header['req_id'] ?? null;
        FrameExchange::invoke(
            fn (Frame $f) => ($this->handler)($f, $fromPeerId),
            $innerFrame,
        )->then(
            function (Frame $reply) use ($fromPeerId, $sessionId, $sessionKey, $session, $reqId): void {
                if ($this->conn === null || !isset($this->sessions[$sessionKey])) {
                    return;
                }
                if (!$this->trustStore->isTrusted($session->remotePeerId)) {
                    unset($this->sessions[$sessionKey]);

                    return;
                }
                $header = $reply->header;
                if ($reqId !== null && !isset($header['req_id'])) {
                    $header['req_id'] = $reqId;
                }
                $wire = $this->codec->encode(new Frame($header, $reply->payload));
                $this->sendOpaque($fromPeerId, $sessionId, chr(self::ENV_AEAD) . $session->encrypt($wire));
            },
            function (Throwable $e) use ($fromPeerId, $sessionId, $sessionKey, $session, $reqId): void {
                if ($this->conn === null || !isset($this->sessions[$sessionKey])) {
                    return;
                }
                if (!$this->trustStore->isTrusted($session->remotePeerId)) {
                    unset($this->sessions[$sessionKey]);

                    return;
                }
                $header = ['error' => $e->getMessage()];
                if ($reqId !== null) {
                    $header['req_id'] = $reqId;
                }
                $wire = $this->codec->encode(new Frame($header));
                $this->sendOpaque($fromPeerId, $sessionId, chr(self::ENV_AEAD) . $session->encrypt($wire));
            },
        );
    }

    private function sendOpaque(string $toPeerId, string $sessionId, string $opaquePayload): void
    {
        $this->conn?->write($this->codec->encode(new Frame([
            'op' => 'relay_forward',
            'to_peer_id' => $toPeerId,
            'session_id' => $sessionId,
        ], $opaquePayload)));
    }
}
