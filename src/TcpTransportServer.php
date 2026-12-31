<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\EventLoop\Loop;
use React\EventLoop\LoopInterface;
use React\Promise\PromiseInterface;
use React\Socket\ConnectionInterface;
use React\Socket\SocketServer;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Protocol\Framing\FrameCodec;
use Valgorithms\Rigmesh\Protocol\Privacy\PrivacySanitizer;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\SecureSession;
use Valgorithms\Rigmesh\Security\SessionHandshake;
use Valgorithms\Rigmesh\Security\TrustStore;

/**
 * Authenticated, encrypted RM01-over-TCP server using mutual Ed25519 + X25519 handshake
 * and XChaCha20-Poly1305 AEAD. Does NOT listen until listen() is explicitly called.
 */
final class TcpTransportServer
{
    private readonly LoopInterface $loop;
    private readonly FrameCodec $codec;
    private ?SocketServer $server = null;

    /** @var array<int, ConnectionInterface> */
    private array $connections = [];

    /** @var callable(Frame, string): (Frame|PromiseInterface<Frame>) */
    private $handler;

    /**
     * @param callable(Frame, string): (Frame|PromiseInterface<Frame>) $handler receives ($frame, $remotePeerId)
     */
    public function __construct(
        private readonly DeviceIdentity $identity,
        private readonly TrustStore $trustStore,
        callable $handler,
        ?LoopInterface $loop = null,
        ?FrameCodec $codec = null,
    ) {
        $this->handler = $handler;
        $this->loop = $loop ?? Loop::get();
        $this->codec = $codec ?? new FrameCodec();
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

    public function close(): void
    {
        if ($this->server !== null) {
            $this->server->close();
            $this->server = null;
        }
        $active = $this->connections;
        $this->connections = [];
        foreach ($active as $conn) {
            $conn->close();
        }
    }

    private function handleConnection(ConnectionInterface $conn): void
    {
        $connId = spl_object_id($conn);
        $this->connections[$connId] = $conn;
        $conn->on('close', function () use ($connId): void {
            unset($this->connections[$connId]);
        });

        $buffer = '';
        $handshake = new SessionHandshake($this->identity, $this->trustStore, isServer: true);
        /** @var SecureSession|null $session */
        $session = null;

        $conn->on('data', function (string $chunk) use ($conn, &$buffer, $handshake, &$session): void {
            $buffer .= $chunk;
            try {
                $frames = $this->codec->drain($buffer);
            } catch (Throwable) {
                $conn->close();

                return;
            }

            foreach ($frames as $frame) {
                if ($session === null) {
                    if (($frame->header['op'] ?? '') !== 'handshake_hello') {
                        $conn->end($this->codec->encode(new Frame(['op' => 'handshake_error', 'error' => 'handshake required'])));

                        return;
                    }
                    try {
                        $session = $handshake->complete($frame->header);
                        $serverHello = $handshake->createHello();
                        $conn->write($this->codec->encode(new Frame(['op' => 'handshake_hello', ...$serverHello])));
                    } catch (Throwable $e) {
                        $conn->end($this->codec->encode(new Frame([
                            'op' => 'handshake_error',
                            'error' => PrivacySanitizer::sanitizeString($e->getMessage()),
                        ])));

                        return;
                    }
                    continue;
                }

                if (($frame->header['op'] ?? '') !== 'aead') {
                    $conn->close();

                    return;
                }

                try {
                    $plainWire = $session->decrypt($frame->payload);
                    $innerFrame = $this->codec->decodeSingle($plainWire);
                } catch (Throwable) {
                    $conn->close();

                    return;
                }

                $remotePeerId = $session->remotePeerId;
                $activeSession = $session;
                $reqId = $innerFrame->header['req_id'] ?? null;

                FrameExchange::invoke(
                    fn (Frame $f) => ($this->handler)($f, $remotePeerId),
                    $innerFrame
                )->then(
                    function (Frame $reply) use ($conn, $activeSession, $reqId): void {
                        $header = $reply->header;
                        if ($reqId !== null && !isset($header['req_id'])) {
                            $header['req_id'] = $reqId;
                        }
                        $wire = $this->codec->encode(new Frame($header, $reply->payload));
                        $conn->write($this->codec->encode(new Frame(['op' => 'aead'], $activeSession->encrypt($wire))));
                    },
                    function (Throwable $e) use ($conn, $activeSession, $reqId): void {
                        $header = ['error' => PrivacySanitizer::sanitizeString($e->getMessage())];
                        if ($reqId !== null) {
                            $header['req_id'] = $reqId;
                        }
                        $wire = $this->codec->encode(new Frame($header));
                        $conn->write($this->codec->encode(new Frame(['op' => 'aead'], $activeSession->encrypt($wire))));
                    }
                );
            }
        });
    }
}
