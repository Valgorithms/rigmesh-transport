<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Tests;

use PHPUnit\Framework\TestCase;
use React\EventLoop\StreamSelectLoop;
use Throwable;
use Valgorithms\Rigmesh\Protocol\Dto\IceCandidate;
use Valgorithms\Rigmesh\Protocol\Enum\CapabilityScope;
use Valgorithms\Rigmesh\Protocol\Enum\NetworkScope;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;
use Valgorithms\Rigmesh\Security\DeviceIdentity;
use Valgorithms\Rigmesh\Security\TrustStore;
use Valgorithms\Rigmesh\Transport\TransportInterface;
use Valgorithms\Rigmesh\Transport\Wan\BlindRelayServer;
use Valgorithms\Rigmesh\Transport\Wan\RelayedTransportClient;
use Valgorithms\Rigmesh\Transport\Wan\RelayPeerEndpoint;
use Valgorithms\Rigmesh\Transport\Wan\StunClient;
use Valgorithms\Rigmesh\Transport\Wan\StunCodec;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportClient;
use Valgorithms\Rigmesh\Transport\Wan\UdpTransportServer;
use Valgorithms\Rigmesh\Transport\Wan\WanConnector;

final class WanTransportTest extends TestCase
{
    public function testStunCodecRoundTripIpv4Ipv6AndFallback(): void
    {
        $txId = random_bytes(12);
        $req = StunCodec::encodeBindingRequest($txId);
        self::assertTrue(StunCodec::isBindingRequest($req));

        $xorV4 = StunCodec::encodeBindingResponse($txId, '203.0.113.19', 54321, useXor: true);
        $decodedV4 = StunCodec::decode($xorV4);
        self::assertSame(StunCodec::TYPE_BINDING_RESPONSE, $decodedV4['type']);
        self::assertSame($txId, $decodedV4['transaction_id']);
        self::assertSame('203.0.113.19', $decodedV4['mapped_address']);
        self::assertSame(54321, $decodedV4['mapped_port']);
        self::assertTrue($decodedV4['is_xor']);

        $plainV4 = StunCodec::encodeBindingResponse($txId, '198.51.100.7', 40000, useXor: false);
        $decodedPlain = StunCodec::decode($plainV4);
        self::assertSame('198.51.100.7', $decodedPlain['mapped_address']);
        self::assertSame(40000, $decodedPlain['mapped_port']);
        self::assertFalse($decodedPlain['is_xor']);

        $xorV6 = StunCodec::encodeBindingResponse($txId, '2001:db8::1', 51820, useXor: true);
        $decodedV6 = StunCodec::decode($xorV6);
        self::assertSame('2001:db8::1', $decodedV6['mapped_address']);
        self::assertSame(51820, $decodedV6['mapped_port']);
        self::assertTrue($decodedV6['is_xor']);
    }

    public function testUdpStunDiscoveryRpcDatagramUntrustedAndLiveRevocation(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $rogueId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::StreamView, CapabilityScope::InputGamepad]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::StreamView]);

        $receivedDatagrams = [];
        $server = new UdpTransportServer(
            $serverId,
            $serverTrust,
            static fn (Frame $req): Frame => new Frame(['op' => 'pong'], strtoupper($req->payload)),
            $loop,
            null,
            static function (string $payload, string $peerId) use (&$receivedDatagrams): void {
                $receivedDatagrams[] = [$peerId, $payload];
            },
            enableStunResponder: true,
        );
        $addr = $server->listen('127.0.0.1:0');

        $stunResult = null;
        $rpcReply = null;
        $rogueError = null;
        $serverPushed = [];
        $postRevokeReply = null;

        $stunClient = new StunClient($loop);
        $client = new UdpTransportClient($addr, $clientId, $clientTrust, 2.0, $loop);
        $client->onDatagram(static function (string $payload) use (&$serverPushed): void {
            $serverPushed[] = $payload;
        });
        $rogueClient = new UdpTransportClient($addr, $rogueId, $clientTrust, 1.0, $loop);

        $stunClient->discover($addr, 1.0)->then(static function (array $res) use (&$stunResult): void {
            $stunResult = $res;
        });

        $client->sendFrame(new Frame(['op' => 'ping'], 'hello-wan'))->then(
            static function (Frame $f) use (&$rpcReply, $client, $server, $serverTrust, $clientId, &$postRevokeReply, $loop): void {
                $rpcReply = $f;
                $client->sendDatagram('input-gamepad-state-1');
                foreach ($server->activeSessionTokens() as $token) {
                    $server->sendDatagram($token, 'video-slice-1');
                }
                $loop->addTimer(0.1, static function () use ($serverTrust, $clientId, $client, &$postRevokeReply): void {
                    $serverTrust->revoke($clientId->peerId);
                    $client->sendFrame(new Frame(['op' => 'ping'], 'after-revoke'))->then(
                        static function (Frame $r) use (&$postRevokeReply): void {
                            $postRevokeReply = $r->payload;
                        },
                        static function (Throwable $_): void {
                        },
                    );
                });
            },
        );

        $rogueClient->sendFrame(new Frame(['op' => 'ping'], 'nope'))->then(
            null,
            static function (Throwable $e) use (&$rogueError): void {
                $rogueError = $e->getMessage();
            },
        );

        $loop->addTimer(0.45, static function () use ($client, $rogueClient, $server, $loop): void {
            $client->close();
            $rogueClient->close();
            $server->close();
            $loop->stop();
        });
        $loop->run();

        self::assertIsArray($stunResult);
        self::assertSame('127.0.0.1', $stunResult['address']);
        self::assertGreaterThan(0, $stunResult['port']);
        self::assertInstanceOf(Frame::class, $rpcReply);
        self::assertSame('HELLO-WAN', $rpcReply->payload);
        self::assertSame(NetworkScope::WanDirect, $client->linkInfo()->networkScope);
        self::assertSame([[$clientId->peerId, 'input-gamepad-state-1']], $receivedDatagrams);
        self::assertSame(['video-slice-1'], $serverPushed);
        self::assertIsString($rogueError);
        self::assertStringContainsString('not trusted', $rogueError);
        self::assertNull($postRevokeReply);
    }

    public function testBlindRelayEndToEndEncryptionAndZeroPlaintextExposure(): void
    {
        $loop = new StreamSelectLoop();
        $hostId = DeviceIdentity::generate();
        $guestId = DeviceIdentity::generate();
        $secretPayload = 'top-secret-wan-payload-987654';
        $secretReply = 'host-confidential-reply-123456';

        $hostTrust = new TrustStore();
        $hostTrust->trust($guestId->publicKey, 'guest', [CapabilityScope::StreamView]);
        $guestTrust = new TrustStore();
        $guestTrust->trust($hostId->publicKey, 'host', [CapabilityScope::StreamView]);

        $observedPayloads = [];
        $relay = new BlindRelayServer(null, $loop, null, static function (string $from, string $to, string $opaque) use (&$observedPayloads): void {
            $observedPayloads[] = $opaque;
        });
        $relayUri = $relay->listen('127.0.0.1:0');

        $hostEndpoint = new RelayPeerEndpoint(
            $relayUri,
            $hostId,
            $hostTrust,
            static fn (Frame $req): Frame => new Frame(['op' => 'ok', 'seen' => $req->payload], $secretReply),
            3.0,
            $loop,
        );

        $replyFrame = null;
        $fetchedCandidates = null;
        $candidate = new IceCandidate('c1', 'srflx', 'udp', '127.0.0.1', 59999, priority: 120);

        $hostEndpoint->connect([$candidate])->then(static function () use ($hostEndpoint, $hostId, $guestId, $guestTrust, $relayUri, $secretPayload, $loop, &$replyFrame, &$fetchedCandidates): void {
            $guestProbe = new RelayPeerEndpoint($relayUri, $guestId, $guestTrust, static fn (Frame $f): Frame => $f, 3.0, $loop);
            $guestProbe->connect()->then(static function () use ($guestProbe, $hostId, &$fetchedCandidates): void {
                $guestProbe->getCandidates($hostId->peerId)->then(static function (array $list) use ($guestProbe, &$fetchedCandidates): void {
                    $fetchedCandidates = $list;
                    $guestProbe->close();
                });
            });

            $client = new RelayedTransportClient($relayUri, $hostId->peerId, $guestId, $guestTrust, 3.0, $loop);
            $client->sendFrame(new Frame(['op' => 'echo'], $secretPayload))->then(static function (Frame $f) use (&$replyFrame): void {
                $replyFrame = $f;
            });
        });

        $loop->addTimer(0.45, static function () use ($hostEndpoint, $relay, $loop): void {
            $hostEndpoint->close();
            $relay->close();
            $loop->stop();
        });
        $loop->run();

        self::assertIsArray($fetchedCandidates);
        self::assertCount(1, $fetchedCandidates);
        self::assertSame(59999, $fetchedCandidates[0]->port);
        self::assertInstanceOf(Frame::class, $replyFrame);
        self::assertSame($secretReply, $replyFrame->payload);
        self::assertNotEmpty($observedPayloads);
        foreach ($observedPayloads as $opaque) {
            self::assertStringNotContainsString($secretPayload, $opaque);
            self::assertStringNotContainsString($secretReply, $opaque);
        }
    }

    public function testWanConnectorPrefersDirectUdpAndFallsBackToRelay(): void
    {
        $loop = new StreamSelectLoop();
        $hostId = DeviceIdentity::generate();
        $guestId = DeviceIdentity::generate();
        $hostTrust = new TrustStore();
        $hostTrust->trust($guestId->publicKey, 'guest', [CapabilityScope::StreamView]);
        $guestTrust = new TrustStore();
        $guestTrust->trust($hostId->publicKey, 'host', [CapabilityScope::StreamView]);

        $udpServer = new UdpTransportServer(
            $hostId,
            $hostTrust,
            static fn (Frame $f): Frame => new Frame(['via' => 'udp'], $f->payload),
            $loop,
        );
        $udpAddr = $udpServer->listen('127.0.0.1:0');
        [$udpHost, $udpPort] = StunCodec::splitHostPort($udpAddr);

        $relay = new BlindRelayServer(null, $loop);
        $relayUri = $relay->listen('127.0.0.1:0');
        $hostRelay = new RelayPeerEndpoint(
            $relayUri,
            $hostId,
            $hostTrust,
            static fn (Frame $f): Frame => new Frame(['via' => 'relay'], $f->payload),
            3.0,
            $loop,
        );

        $directReply = null;
        $directScope = null;
        $fallbackReply = null;
        $fallbackScope = null;

        $connector = new WanConnector($guestId, $guestTrust, $loop);

        $hostRelay->connect()->then(static function () use ($connector, $hostId, $relayUri, $udpHost, $udpPort, &$directReply, &$directScope, &$fallbackReply, &$fallbackScope): void {
            // 1) Reachable direct UDP candidate wins
            $goodCand = new IceCandidate('udp-good', 'host', 'udp', $udpHost, $udpPort, priority: 200);
            $connector->connect([$goodCand], $hostId->peerId, $relayUri, 0.3, 2.0)->then(
                static function (TransportInterface $t) use ($connector, &$directReply, &$directScope): void {
                    $directScope = $connector->lastMetrics()?->networkScope;
                    $t->sendFrame(new Frame(['op' => 'ping'], 'd1'))->then(static function (Frame $r) use ($t, &$directReply): void {
                        $directReply = $r;
                        $t->close();
                    });
                },
            );

            // 2) Unreachable UDP candidate falls back to blind relay
            $deadServer = @stream_socket_server('udp://127.0.0.1:0', $e1, $e2, STREAM_SERVER_BIND);
            $deadAddr = is_resource($deadServer) ? (string) stream_socket_get_name($deadServer, false) : '127.0.0.1:1';
            if (is_resource($deadServer)) {
                fclose($deadServer);
            }
            [$deadHost, $deadPort] = StunCodec::splitHostPort($deadAddr);
            $deadCand = new IceCandidate('udp-dead', 'srflx', 'udp', $deadHost, $deadPort, priority: 100);
            $connector->connect([$deadCand], $hostId->peerId, $relayUri, 0.15, 2.0)->then(
                static function (TransportInterface $t) use (&$fallbackReply, &$fallbackScope): void {
                    $fallbackScope = $t->linkInfo()->networkScope;
                    $t->sendFrame(new Frame(['op' => 'ping'], 'r1'))->then(static function (Frame $r) use ($t, &$fallbackReply): void {
                        $fallbackReply = $r;
                        $t->close();
                    });
                },
            );
        });

        $loop->addTimer(0.6, static function () use ($hostRelay, $udpServer, $relay, $loop): void {
            $hostRelay->close();
            $udpServer->close();
            $relay->close();
            $loop->stop();
        });
        $loop->run();

        self::assertSame(NetworkScope::WanDirect, $directScope);
        self::assertInstanceOf(Frame::class, $directReply);
        self::assertSame('udp', $directReply->header['via']);
        self::assertSame(NetworkScope::WanRelayed, $fallbackScope);
        self::assertInstanceOf(Frame::class, $fallbackReply);
        self::assertSame('relay', $fallbackReply->header['via']);
    }

    public function testUdpSocketBuffersHandleLargeKeyframeBurstWithoutDrop(): void
    {
        if (function_exists('socket_import_stream')) {
            $raw = @stream_socket_server('udp://127.0.0.1:0', $errno, $errstr, STREAM_SERVER_BIND);
            self::assertIsResource($raw);
            $sizes = UdpTransportServer::configureSocketBuffers($raw);
            fclose($raw);
            self::assertNotNull($sizes['rcvbuf']);
            self::assertGreaterThan(65_536, $sizes['rcvbuf']);
        }

        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::Observe]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);

        $server = new UdpTransportServer(
            $serverId,
            $serverTrust,
            static fn (Frame $f): Frame => new Frame(['ok' => true]),
            $loop,
        );
        $addr = $server->listen('127.0.0.1:0');
        $client = new UdpTransportClient($addr, $clientId, $clientTrust, 3.0, $loop);

        $received = 0;
        $total = 105;
        $client->onDatagram(static function (string $payload) use (&$received, $total, $loop): void {
            if (strlen($payload) === 1170) {
                $received++;
                if ($received >= $total) {
                    $loop->stop();
                }
            }
        });

        $loop->addTimer(3.0, static function () use ($loop): void {
            $loop->stop();
        });

        $client->sendFrame(new Frame(['op' => 'ping']))->then(
            static function () use ($server, $total): void {
                $tokens = $server->activeSessionTokens();
                if ($tokens === []) {
                    return;
                }
                $chunk = str_repeat('K', 1170);
                for ($i = 0; $i < $total; $i++) {
                    $server->sendDatagram($tokens[0], $chunk);
                }
            },
        );

        $loop->run();
        $client->close();
        $server->close();

        self::assertSame($total, $received, "Expected all {$total} burst datagrams (~123 KB keyframe) to arrive without UDP buffer drop.");
    }

    public function testUdpServerTracksRequestTokenDirectSendAndPrunesStaleSessions(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::Observe]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);

        $capturedToken = null;
        /** @var UdpTransportServer|null $server */
        $server = null;
        $server = new UdpTransportServer(
            $serverId,
            $serverTrust,
            static function (Frame $f) use (&$server, &$capturedToken): Frame {
                if (($f->header['op'] ?? '') === 'get_token') {
                    $capturedToken = $server?->currentRequestSessionToken();
                }

                return new Frame(['ok' => true, 'op' => $f->header['op'] ?? '']);
            },
            $loop,
        );
        $addr = $server->listen('127.0.0.1:0');
        $client = new UdpTransportClient($addr, $clientId, $clientTrust, 2.0, $loop);

        $received = 0;
        $total = 200;
        $rpcAfterBurstOk = false;
        $client->onDatagram(static function (string $payload) use (&$received): void {
            if (strlen($payload) === 1170) {
                $received++;
            }
        });

        $loop->addTimer(2.5, static function () use ($loop): void {
            $loop->stop();
        });

        $client->sendFrame(new Frame(['op' => 'get_token']))->then(
            static function () use ($server, $client, &$capturedToken, $total, &$rpcAfterBurstOk, $loop): void {
                if (!is_string($capturedToken)) {
                    return;
                }
                $chunk = str_repeat('F', 1170);
                for ($i = 0; $i < $total; $i++) {
                    $server->sendDatagram($capturedToken, $chunk);
                }
                $client->sendFrame(new Frame(['op' => 'ping_after_burst']))->then(
                    static function (Frame $reply) use (&$rpcAfterBurstOk, $loop): void {
                        $rpcAfterBurstOk = (($reply->header['ok'] ?? false) === true);
                        $loop->addTimer(0.15, static fn () => $loop->stop());
                    },
                );
            },
        );

        $loop->run();

        self::assertIsString($capturedToken);
        self::assertSame(16, strlen($capturedToken));
        self::assertSame($total, $received, "Expected all {$total} direct-send burst datagrams (~234 KB) to arrive.");
        self::assertTrue($rpcAfterBurstOk, 'Expected RPC sent immediately after video burst to succeed without head-of-line stall.');
        self::assertContains($capturedToken, $server->activeSessionTokens());

        $prunedZero = $server->pruneStaleSessions(maxIdleSeconds: 10, nowUnix: time());
        self::assertSame(0, $prunedZero);
        self::assertContains($capturedToken, $server->activeSessionTokens());

        $prunedIdle = $server->pruneStaleSessions(maxIdleSeconds: 10, nowUnix: time() + 100);
        self::assertSame(1, $prunedIdle);
        self::assertSame([], $server->activeSessionTokens());

        // Re-handshake and verify explicit removeSession()
        $loop2 = new StreamSelectLoop();
        $server2 = new UdpTransportServer(
            $serverId,
            $serverTrust,
            static fn (Frame $f): Frame => new Frame(['ok' => true]),
            $loop2,
        );
        $addr2 = $server2->listen('127.0.0.1:0');
        $client2 = new UdpTransportClient($addr2, $clientId, $clientTrust, 2.0, $loop2);
        $loop2->addTimer(1.5, static fn () => $loop2->stop());
        $client2->sendFrame(new Frame(['op' => 'ping']))->then(static fn () => $loop2->stop());
        $loop2->run();

        $tokens2 = $server2->activeSessionTokens();
        self::assertCount(1, $tokens2);
        $server2->removeSession($tokens2[0]);
        self::assertSame([], $server2->activeSessionTokens());

        $client->close();
        $server->close();
        $client2->close();
        $server2->close();
    }

    public function testClientDirectSendDatagramBurstWithConcurrentRpc(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::Observe]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);

        $received = 0;
        $total = 50;
        $rpcOk = false;

        $server = new UdpTransportServer(
            $serverId,
            $serverTrust,
            static fn (Frame $f): Frame => new Frame(['ok' => true]),
            $loop,
            null,
            static function (string $payload) use (&$received): void {
                if (strlen($payload) === 32) {
                    $received++;
                }
            },
        );
        $addr = $server->listen('127.0.0.1:0');
        $client = new UdpTransportClient($addr, $clientId, $clientTrust, 2.0, $loop);

        $loop->addTimer(2.0, static fn () => $loop->stop());

        $client->sendFrame(new Frame(['op' => 'handshake']))->then(
            static function () use ($client, $total, &$rpcOk, $loop): void {
                $dgram = str_repeat('H', 32);
                for ($i = 0; $i < $total; $i++) {
                    $client->sendDatagram($dgram);
                }
                $client->sendFrame(new Frame(['op' => 'ping']))->then(
                    static function (Frame $reply) use (&$rpcOk, $loop): void {
                        $rpcOk = (($reply->header['ok'] ?? false) === true);
                        $loop->addTimer(0.15, static fn () => $loop->stop());
                    },
                );
            },
        );

        $loop->run();
        $client->close();
        $server->close();

        self::assertSame($total, $received);
        self::assertTrue($rpcOk);
    }

    public function testBidirectionalUdpBatchDrainDeliversAllDatagrams(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();
        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::Observe]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);

        $serverReceived = 0;
        $batchCalls = 0;
        $clientReceived = 0;
        $burst = 40;
        $orderEvents = [];

        /** @var UdpTransportServer|null $server */
        $server = null;
        $server = new UdpTransportServer(
            identity: $serverId,
            trustStore: $serverTrust,
            handler: static function (Frame $f) use (&$server, &$orderEvents, $burst): Frame {
                $op = (string) ($f->header['op'] ?? '');
                $orderEvents[] = 'rpc:' . $op;
                if ($op === 'push_burst' && $server !== null) {
                    $tok = $server->currentRequestSessionToken();
                    if ($tok !== null) {
                        for ($i = 0; $i < $burst; $i++) {
                            $server->sendDatagram($tok, pack('N', $i) . str_repeat('V', 28));
                        }
                    }
                }

                return new Frame(['ok' => true]);
            },
            loop: $loop,
            datagramBatchHandler: static function (array $batch) use (&$serverReceived, &$batchCalls, &$orderEvents): void {
                $batchCalls++;
                $serverReceived += count($batch);
                $orderEvents[] = 'batch:' . count($batch);
            },
        );

        $addr = $server->listen('127.0.0.1:0');
        $client = new UdpTransportClient($addr, $clientId, $clientTrust, 2.0, $loop);
        $client->onDatagram(static function (string $payload) use (&$clientReceived, $burst, $loop): void {
            if (strlen($payload) === 32) {
                $clientReceived++;
                if ($clientReceived >= $burst) {
                    $loop->addTimer(0.05, static fn () => $loop->stop());
                }
            }
        });

        $loop->addTimer(2.0, static fn () => $loop->stop());
        $client->sendFrame(new Frame(['op' => 'handshake']))->then(
            static function () use ($client, $burst): void {
                for ($i = 0; $i < $burst; $i++) {
                    $client->sendDatagram(str_repeat('M', 24));
                }
                $client->sendFrame(new Frame(['op' => 'push_burst']));
            },
        );

        $loop->run();
        $client->close();
        $server->close();

        self::assertSame($burst, $serverReceived);
        self::assertGreaterThanOrEqual(1, $batchCalls);
        self::assertSame($burst, $clientReceived);
        self::assertSame('rpc:handshake', $orderEvents[0] ?? null);
        // Causal order: datagrams sent before push_burst are flushed before rpc:push_burst
        $pushIdx = array_search('rpc:push_burst', $orderEvents, true);
        self::assertIsInt($pushIdx);
        self::assertGreaterThan(1, $pushIdx);
    }

    public function testSendDatagramsBurstAndRevocationStop(): void
    {
        $loop = new StreamSelectLoop();
        $serverId = DeviceIdentity::generate();
        $clientId = DeviceIdentity::generate();

        $serverTrust = new TrustStore();
        $serverTrust->trust($clientId->publicKey, 'client', [CapabilityScope::Observe, CapabilityScope::StreamView]);
        $clientTrust = new TrustStore();
        $clientTrust->trust($serverId->publicKey, 'server', [CapabilityScope::Observe]);

        $capturedToken = null;
        $server = null;
        $burstSent = 0;
        $received = 0;
        $burstSize = 12;

        $server = new UdpTransportServer(
            $serverId,
            $serverTrust,
            static function (Frame $frame) use (&$server, &$capturedToken, &$burstSent, $burstSize): Frame {
                $op = (string) ($frame->header['op'] ?? '');
                if ($op === 'send_burst' && $server !== null) {
                    $tok = $server->currentRequestSessionToken();
                    $capturedToken = $tok;
                    if ($tok !== null) {
                        $payloads = [];
                        for ($i = 0; $i < $burstSize; $i++) {
                            $payloads[] = pack('N', $i) . str_repeat('B', 64);
                        }
                        $burstSent = $server->sendDatagrams($tok, $payloads);
                    }
                }

                return new Frame(['ok' => true]);
            },
            loop: $loop,
        );

        $addr = $server->listen('127.0.0.1:0');
        $client = new UdpTransportClient($addr, $clientId, $clientTrust, 2.0, $loop);
        $client->onDatagram(static function (string $payload) use (&$received, $burstSize, $loop): void {
            if (strlen($payload) === 68) {
                $received++;
                if ($received >= $burstSize) {
                    $loop->addTimer(0.05, static fn () => $loop->stop());
                }
            }
        });

        $loop->addTimer(2.0, static fn () => $loop->stop());
        $client->sendFrame(new Frame(['op' => 'send_burst']));
        $loop->run();

        self::assertSame($burstSize, $burstSent);
        self::assertSame($burstSize, $received);
        self::assertIsString($capturedToken);
        self::assertSame([$capturedToken], $server->activeSessionTokens());

        $serverTrust->revoke($clientId->peerId);
        self::assertSame(0, $server->sendDatagrams($capturedToken, ['should_not_send']));
        self::assertSame([], $server->activeSessionTokens());

        $client->close();
        $server->close();
    }
}
