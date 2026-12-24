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

/**
 * End-to-end encrypted RM01 transport client routed through a BlindRelayServer.
 * The relay authenticates both peers via Ed25519 and forwards strictly opaque AEAD blobs.
 */
final class RelayedTransportClient implements TransportInterface
{
    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly FrameCodec $codec;
    private int $nextReqId = 1;

    public function __construct(
        private readonly string $relayUri,
        private readonly string $targetPeerId,
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly float $timeoutSeconds = 5.0,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?FrameCodec $codec = null,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly ?LinkInfo $linkInfoOverride = null,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector(['dns' => false, 'timeout' => $this->timeoutSeconds], $this->loop);
        $this->codec = $codec ?? new FrameCodec();
    }

    public function name(): string
    {
        return 'relay';
    }

    public function linkInfo(): LinkInfo
    {
        return $this->linkInfoOverride ?? new LinkInfo(
            kind: 'relay',
            provenance: Provenance::Measured,
            osEnv: $this->osEnv,
            networkScope: NetworkScope::WanRelayed,
        );
    }

    /**
     * @return PromiseInterface<Frame>
     */
    public function sendFrame(Frame $frame): PromiseInterface
    {
        $deferred = new Deferred();
        $settled = false;
        $reqId = $this->nextReqId++;
        $sessionId = 'r_' . bin2hex(random_bytes(8));

        $timer = $this->loop->addTimer($this->timeoutSeconds, static function () use ($deferred, &$settled): void {
            if (!$settled) {
                $settled = true;
                $deferred->reject(new RuntimeException('Relayed transport request timed out.'));
            }
        });

        $this->connector->connect($this->relayUri)->then(
            function (ConnectionInterface $conn) use ($frame, $reqId, $sessionId, $deferred, $timer, &$settled): void {
                if ($settled) {
                    $conn->close();

                    return;
                }

                $buffer = '';
                $handshake = new SessionHandshake($this->identity, $this->trustStore, isServer: false);
                /** @var SecureSession|null $session */
                $session = null;

                $fail = function (Throwable $e) use ($conn, $deferred, $timer, &$settled): void {
                    if (!$settled) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $conn->close();
                        $deferred->reject($e);
                    }
                };

                $conn->on('data', function (string $chunk) use ($conn, &$buffer, $handshake, &$session, $frame, $reqId, $sessionId, $deferred, $timer, &$settled, $fail): void {
                    if ($settled) {
                        return;
                    }
                    $buffer .= $chunk;
                    try {
                        $frames = $this->codec->drain($buffer);
                    } catch (Throwable $e) {
                        $fail($e);

                        return;
                    }

                    foreach ($frames as $msg) {
                        $op = (string) ($msg->header['op'] ?? '');
                        if ($op === 'relay_challenge') {
                            $nonce = base64_decode((string) ($msg->header['nonce'] ?? ''), true);
                            if (!is_string($nonce)) {
                                $fail(new RuntimeException('Malformed relay challenge.'));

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

                        if ($op === 'relay_auth_error' || $op === 'relay_error') {
                            $fail(new RuntimeException((string) ($msg->header['error'] ?? 'relay error')));

                            return;
                        }

                        if ($op === 'relay_auth_ok') {
                            $helloPayload = json_encode(['client_hello' => $handshake->createHello()], JSON_THROW_ON_ERROR);
                            $conn->write($this->codec->encode(new Frame([
                                'op' => 'relay_forward',
                                'to_peer_id' => $this->targetPeerId,
                                'session_id' => $sessionId,
                            ], chr(RelayPeerEndpoint::ENV_HANDSHAKE) . $helloPayload)));
                            continue;
                        }

                        if ($op !== 'relay_forwarded') {
                            continue;
                        }
                        if (($msg->header['from_peer_id'] ?? '') !== $this->targetPeerId) {
                            continue;
                        }
                        if (($msg->header['session_id'] ?? '') !== $sessionId || $msg->payload === '') {
                            continue;
                        }

                        $envType = ord($msg->payload[0]);
                        $envBody = substr($msg->payload, 1);

                        if ($session === null) {
                            if ($envType !== RelayPeerEndpoint::ENV_HANDSHAKE) {
                                $fail(new RuntimeException('Expected end-to-end handshake envelope through relay.'));

                                return;
                            }
                            try {
                                /** @var array<string, mixed> $hsMsg */
                                $hsMsg = json_decode($envBody, true, 16, JSON_THROW_ON_ERROR);
                                if (isset($hsMsg['error'])) {
                                    throw new RuntimeException((string) $hsMsg['error']);
                                }
                                $serverHello = $hsMsg['server_hello'] ?? null;
                                if (!is_array($serverHello)) {
                                    throw new RuntimeException('Malformed relayed server_hello.');
                                }
                                $session = $handshake->complete($serverHello);
                                if ($session->remotePeerId !== $this->targetPeerId) {
                                    throw new RuntimeException('Relayed server identity mismatch.');
                                }
                            } catch (Throwable $e) {
                                $fail($e);

                                return;
                            }

                            $innerWire = $this->codec->encode(new Frame([...$frame->header, 'req_id' => $reqId], $frame->payload));
                            $conn->write($this->codec->encode(new Frame([
                                'op' => 'relay_forward',
                                'to_peer_id' => $this->targetPeerId,
                                'session_id' => $sessionId,
                            ], chr(RelayPeerEndpoint::ENV_AEAD) . $session->encrypt($innerWire))));
                            continue;
                        }

                        if ($envType !== RelayPeerEndpoint::ENV_AEAD) {
                            $fail(new RuntimeException('Unencrypted envelope received after end-to-end handshake.'));

                            return;
                        }

                        try {
                            $plainWire = $session->decrypt($envBody);
                            $reply = $this->codec->decodeSingle($plainWire);
                        } catch (Throwable $e) {
                            $fail($e);

                            return;
                        }

                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $conn->close();
                        if (isset($reply->header['error'])) {
                            $deferred->reject(new RuntimeException((string) $reply->header['error']));

                            return;
                        }
                        $deferred->resolve($reply);

                        return;
                    }
                });

                $conn->on('error', $fail);
                $conn->on('close', function () use ($deferred, $timer, &$settled): void {
                    if (!$settled) {
                        $settled = true;
                        $this->loop->cancelTimer($timer);
                        $deferred->reject(new RuntimeException('Relay closed connection before peer replied.'));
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

    public function close(): void
    {
    }
}
