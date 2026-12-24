<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\Deferred;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\Connector;
use React\Socket\ConnectorInterface;
use RuntimeException;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\TrustStore;

/**
 * Authenticated, encrypted RM01-over-TCP client speaking to TcpTransportServer.
 * Always disables DNS lookup for IP URIs to avoid Windows ReactPHP wmic deprecation issues.
 */
final class TcpTransportClient implements TransportInterface
{
    private readonly LoopInterface $loop;
    private readonly ConnectorInterface $connector;
    private readonly FrameCodec $codec;
    private int $nextReqId = 1;

    public function __construct(
        private readonly string $uri,
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        private readonly float $timeoutSeconds = 5.0,
        ?LoopInterface $loop = null,
        ?ConnectorInterface $connector = null,
        ?FrameCodec $codec = null,
        private readonly ?LinkInfo $linkInfoOverride = null,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
    ) {
        $this->loop = $loop ?? Loop::get();
        $this->connector = $connector ?? new Connector(['dns' => false, 'timeout' => $this->timeoutSeconds], $this->loop);
        $this->codec = $codec ?? new FrameCodec();
    }

    public function name(): string
    {
        return 'tcp';
    }

    public function linkInfo(): LinkInfo
    {
        return $this->linkInfoOverride ?? new LinkInfo(
            kind: 'tcp',
            provenance: Provenance::Measured,
            osEnv: $this->osEnv,
        );
    }

    public function sendFrame(Frame $frame): PromiseInterface
    {
        $deferred = new Deferred();
        $settled = false;
        $reqId = $this->nextReqId++;

        $timer = $this->loop->addTimer($this->timeoutSeconds, static function () use ($deferred, &$settled): void {
            if (!$settled) {
                $settled = true;
                $deferred->reject(new RuntimeException('TCP transport request timed out.'));
            }
        });

        $this->connector->connect($this->uri)->then(
            function (ConnectionInterface $conn) use ($frame, $reqId, $deferred, $timer, &$settled): void {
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

                $conn->on('data', function (string $chunk) use ($conn, &$buffer, $handshake, &$session, $frame, $reqId, $deferred, $timer, &$settled, $fail): void {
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
                        if ($session === null) {
                            if (($msg->header['op'] ?? '') === 'handshake_error') {
                                $fail(new RuntimeException((string) ($msg->header['error'] ?? 'handshake failed')));

                                return;
                            }
                            if (($msg->header['op'] ?? '') !== 'handshake_hello') {
                                $fail(new RuntimeException('Unexpected server handshake frame.'));

                                return;
                            }
                            try {
                                $session = $handshake->complete($msg->header);
                            } catch (Throwable $e) {
                                $fail($e);

                                return;
                            }

                            $innerHeader = [...$frame->header, 'req_id' => $reqId];
                            $innerWire = $this->codec->encode(new Frame($innerHeader, $frame->payload));
                            $conn->write($this->codec->encode(new Frame(['op' => 'aead'], $session->encrypt($innerWire))));
                            continue;
                        }

                        if (($msg->header['op'] ?? '') !== 'aead') {
                            $fail(new RuntimeException('Unencrypted frame received after handshake.'));

                            return;
                        }

                        try {
                            $plainWire = $session->decrypt($msg->payload);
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
                        $deferred->reject(new RuntimeException('Peer closed TCP connection before replying.'));
                    }
                });

                $clientHello = $handshake->createHello();
                $conn->write($this->codec->encode(new Frame(['op' => 'handshake_hello', ...$clientHello])));
            },
            function (Throwable $e) use ($deferred, $timer, &$settled): void {
                if (!$settled) {
                    $settled = true;
                    $this->loop->cancelTimer($timer);
                    $deferred->reject($e);
                }
            }
        );

        return $deferred->promise();
    }

    public function close(): void
    {
    }
}
