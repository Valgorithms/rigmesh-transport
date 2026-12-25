<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Tests;

use InvalidArgumentException;
use PHPUnit\Framework\TestCase;
use RuntimeException;
use Valgorithms\Rigmesh\Transport\Mux\MuxFrame;
use Valgorithms\Rigmesh\Transport\Mux\MuxStream;
use Valgorithms\Rigmesh\Transport\Mux\StreamMultiplexer;

final class StreamMultiplexerTest extends TestCase
{
    public function testMuxFrameWireLayoutChunkedDrainAndMalformedRejection(): void
    {
        $frame = MuxFrame::data(42, 'hello-mux', fin: true);
        $wire = $frame->encode();

        self::assertSame(MuxFrame::HEADER_BYTES + 9, strlen($wire));
        self::assertSame('RMX1', substr($wire, 0, 4));
        /** @var array{id: int, flags: int, len: int} $hdr */
        $hdr = unpack('Nid/Cflags/Nlen', substr($wire, 4, 9));
        self::assertSame(42, $hdr['id']);
        self::assertSame(MuxFrame::FLAG_DATA | MuxFrame::FLAG_FIN, $hdr['flags']);
        self::assertSame(9, $hdr['len']);
        self::assertSame('hello-mux', substr($wire, 13));

        // Chunked partial drain across arbitrary splits
        $buffer = '';
        $drained = [];
        $combined = MuxFrame::syn(1)->encode() . $wire . MuxFrame::windowUpdate(1, 2048)->encode();
        for ($i = 0, $n = strlen($combined); $i < $n; $i += 3) {
            $buffer .= substr($combined, $i, 3);
            foreach (MuxFrame::drain($buffer) as $f) {
                $drained[] = $f;
            }
        }
        self::assertSame('', $buffer);
        self::assertCount(3, $drained);
        self::assertTrue($drained[0]->hasFlag(MuxFrame::FLAG_SYN));
        self::assertSame('hello-mux', $drained[1]->payload);
        self::assertTrue($drained[1]->hasFlag(MuxFrame::FLAG_FIN));
        self::assertTrue($drained[2]->hasFlag(MuxFrame::FLAG_WINDOW_UPDATE));
        self::assertSame(2048, $drained[2]->lengthOrWindow);

        // Malformed frame checks
        self::assertThrowsRuntime(static function (): void {
            $buf = 'RM01' . str_repeat("\x00", 9);
            MuxFrame::drain($buf);
        }, 'magic');

        self::assertThrowsRuntime(static function (): void {
            $buf = 'RMX1' . pack('NCN', 1, 0x80, 0);
            MuxFrame::drain($buf);
        }, 'flags');

        self::assertThrowsRuntime(static function (): void {
            $buf = 'RMX1' . pack('NCN', 1, MuxFrame::FLAG_WINDOW_UPDATE, 0);
            MuxFrame::drain($buf);
        }, 'positive');

        self::assertThrowsRuntime(static function (): void {
            $buf = 'RMX1' . pack('NCN', 1, MuxFrame::FLAG_WINDOW_UPDATE | MuxFrame::FLAG_DATA, 16);
            MuxFrame::drain($buf);
        }, 'WINDOW_UPDATE');

        self::assertThrowsRuntime(static function (): void {
            $buf = 'RMX1' . pack('NCN', 1, MuxFrame::FLAG_SYN, 4) . 'abcd';
            MuxFrame::drain($buf);
        }, 'FLAG_DATA');

        self::assertThrowsRuntime(static function (): void {
            $buf = 'RMX1' . pack('NCN', 1, MuxFrame::FLAG_DATA, 1025) . str_repeat('x', 1025);
            MuxFrame::drain($buf, 1024);
        }, 'out of bounds');

        try {
            new MuxFrame(1, MuxFrame::FLAG_DATA, 10, 'short');
            self::fail('Expected InvalidArgumentException on mismatched lengthOrWindow.');
        } catch (InvalidArgumentException) {
            self::addToAssertionCount(1);
        }

        // Malformed feed clears recvBuffer on StreamMultiplexer
        $mux = new StreamMultiplexer(true, static function (string $_): void {
        });
        $mux->feedBytes('RMX');
        self::assertSame(3, $mux->bufferedBytes());
        self::assertThrowsRuntime(static function () use ($mux): void {
            $mux->feedBytes('!' . str_repeat("\x00", 12));
        }, 'magic');
        self::assertSame(0, $mux->bufferedBytes());

        // Stream ID 0 is reserved
        self::assertThrowsRuntime(static function () use ($mux): void {
            $mux->feedBytes(MuxFrame::syn(0)->encode());
        }, 'reserved');
    }

    public function testPairedMultiplexersExchangeConcurrentInterleavedStreams(): void
    {
        $clientToServer = '';
        $serverToClient = '';

        $serverReceived = [];
        $serverClosed = [];
        $serverStreams = [];

        /** @var StreamMultiplexer|null $clientMux */
        $clientMux = null;
        /** @var StreamMultiplexer|null $serverMux */
        $serverMux = null;

        $clientMux = new StreamMultiplexer(
            isClient: true,
            sendBytes: static function (string $bytes) use (&$clientToServer): void {
                $clientToServer .= $bytes;
            },
            onStream: static function (MuxStream $stream): void {
                $stream->onData(static function (string $chunk) use ($stream): void {
                    $stream->write(strtoupper($chunk));
                });
                $stream->onClose(static function () use ($stream): void {
                    $stream->close();
                });
            },
        );

        $serverMux = new StreamMultiplexer(
            isClient: false,
            sendBytes: static function (string $bytes) use (&$serverToClient): void {
                $serverToClient .= $bytes;
            },
            onStream: static function (MuxStream $stream) use (&$serverReceived, &$serverClosed, &$serverStreams): void {
                $serverStreams[$stream->id] = $stream;
                $serverReceived[$stream->id] = '';
                $serverClosed[$stream->id] = false;
                $stream->onData(static function (string $chunk) use ($stream, &$serverReceived): void {
                    $serverReceived[$stream->id] .= $chunk;
                });
                $stream->onClose(static function () use ($stream, &$serverClosed): void {
                    $serverClosed[$stream->id] = true;
                    $stream->write('ack:' . $stream->id);
                    $stream->close();
                });
            },
        );

        $c1 = $clientMux->openStream();
        $c2 = $clientMux->openStream();
        $c3 = $clientMux->openStream();
        self::assertSame([1, 3, 5], [$c1->id, $c2->id, $c3->id]);

        $clientReplies = [1 => '', 3 => '', 5 => ''];
        $clientClosed = [1 => false, 3 => false, 5 => false];
        foreach ([$c1, $c2, $c3] as $stream) {
            $stream->onData(static function (string $chunk) use ($stream, &$clientReplies): void {
                $clientReplies[$stream->id] .= $chunk;
            });
            $stream->onClose(static function () use ($stream, &$clientClosed): void {
                $clientClosed[$stream->id] = true;
            });
        }

        // Interleave writes across all three client-initiated streams
        $c1->write('alpha-1|');
        $c3->write('gamma-1|');
        $c2->write('beta-1|');
        $c1->write('alpha-2');
        $c2->write('beta-2');
        $c3->write('gamma-2');
        $c1->close();
        $c2->close();
        $c3->close();

        // Feed in 7-byte slices to verify framing across arbitrary chunk boundaries
        while ($clientToServer !== '') {
            $slice = substr($clientToServer, 0, 7);
            $clientToServer = substr($clientToServer, 7);
            $serverMux->feedBytes($slice);
        }

        // Also open a server-initiated stream (even ID 2) concurrently
        $sPush = $serverMux->openStream();
        self::assertSame(2, $sPush->id);
        $sPushReply = '';
        $sPush->onData(static function (string $chunk) use (&$sPushReply): void {
            $sPushReply .= $chunk;
        });
        $sPush->write('ping');
        $sPush->close();

        while ($serverToClient !== '' || $clientToServer !== '') {
            if ($serverToClient !== '') {
                $slice = substr($serverToClient, 0, 5);
                $serverToClient = substr($serverToClient, 5);
                $clientMux->feedBytes($slice);
            }
            if ($clientToServer !== '') {
                $slice = substr($clientToServer, 0, 5);
                $clientToServer = substr($clientToServer, 5);
                $serverMux->feedBytes($slice);
            }
        }

        self::assertSame([
            1 => 'alpha-1|alpha-2',
            3 => 'beta-1|beta-2',
            5 => 'gamma-1|gamma-2',
        ], $serverReceived);
        self::assertSame([1 => true, 3 => true, 5 => true], $serverClosed);
        self::assertSame([1 => 'ack:1', 3 => 'ack:3', 5 => 'ack:5'], $clientReplies);
        self::assertSame([1 => true, 3 => true, 5 => true], $clientClosed);
        self::assertSame('PING', $sPushReply);
        self::assertSame(0, $clientMux->activeStreamCount());
        self::assertSame(0, $serverMux->activeStreamCount());
    }

    public function testBackpressureQueueWindowUpdateReplenishmentAndDeferredFin(): void
    {
        $c2sQueue = [];
        $s2cQueue = [];

        $clientMux = new StreamMultiplexer(
            isClient: true,
            sendBytes: static function (string $bytes) use (&$c2sQueue): void {
                $c2sQueue[] = $bytes;
            },
            initialWindowBytes: 4096,
            maxPayloadBytes: 2048,
        );

        $received = '';
        $receiverClosed = false;
        $serverMux = new StreamMultiplexer(
            isClient: false,
            sendBytes: static function (string $bytes) use (&$s2cQueue): void {
                $s2cQueue[] = $bytes;
            },
            onStream: static function (MuxStream $stream) use (&$received, &$receiverClosed): void {
                $stream->onData(static function (string $chunk) use (&$received): void {
                    $received .= $chunk;
                });
                $stream->onClose(static function () use (&$receiverClosed, $stream): void {
                    $receiverClosed = true;
                    $stream->close();
                });
            },
            initialWindowBytes: 4096,
            maxPayloadBytes: 2048,
        );

        $payload = str_repeat('0123456789ABCDEF', 1500); // 24,000 bytes (> 5x initial window)
        $stream = $clientMux->openStream();
        $accepted = $stream->write($payload);
        $stream->close();

        self::assertSame(strlen($payload), $accepted);
        self::assertSame(0, $stream->sendWindow());
        self::assertSame(strlen($payload) - 4096, $stream->queuedBytes());
        self::assertTrue($stream->isBackpressured());

        $windowUpdatesSeen = 0;
        $finSawFullPayload = false;

        // Pump wire queues manually until drained, inspecting WINDOW_UPDATE frames along the way
        $iterations = 0;
        while (($c2sQueue !== [] || $s2cQueue !== []) && $iterations < 200) {
            $iterations++;
            while ($c2sQueue !== []) {
                $bytes = array_shift($c2sQueue);
                $frame = MuxFrame::decodeSingle($bytes);
                if ($frame->hasFlag(MuxFrame::FLAG_DATA)) {
                    self::assertLessThanOrEqual(2048, strlen($frame->payload));
                }
                if ($frame->hasFlag(MuxFrame::FLAG_FIN)) {
                    $finSawFullPayload = strlen($received) === strlen($payload);
                }
                $serverMux->feedBytes($bytes);
            }
            while ($s2cQueue !== []) {
                $bytes = array_shift($s2cQueue);
                $frame = MuxFrame::decodeSingle($bytes);
                if ($frame->hasFlag(MuxFrame::FLAG_WINDOW_UPDATE)) {
                    $windowUpdatesSeen++;
                }
                $clientMux->feedBytes($bytes);
            }
        }

        self::assertGreaterThanOrEqual(4, $windowUpdatesSeen);
        self::assertSame($payload, $received);
        self::assertTrue($finSawFullPayload, 'FIN must only be emitted after all queued bytes flush.');
        self::assertTrue($receiverClosed);
        self::assertSame(0, $stream->queuedBytes());
        self::assertSame(0, $clientMux->activeStreamCount());
        self::assertSame(0, $serverMux->activeStreamCount());

        // Also verify synchronous inline pairing does not recurse/overflow on large stream
        $inlineClient = null;
        $inlineServer = null;
        $inlineReceived = '';
        $inlineServer = new StreamMultiplexer(
            isClient: false,
            sendBytes: static function (string $bytes) use (&$inlineClient): void {
                $inlineClient?->feedBytes($bytes);
            },
            onStream: static function (MuxStream $s) use (&$inlineReceived): void {
                $s->onData(static function (string $chunk) use (&$inlineReceived): void {
                    $inlineReceived .= $chunk;
                });
                $s->onClose(static fn () => $s->close());
            },
            initialWindowBytes: 8192,
            maxPayloadBytes: 4096,
        );
        $inlineClient = new StreamMultiplexer(
            isClient: true,
            sendBytes: static function (string $bytes) use ($inlineServer): void {
                $inlineServer->feedBytes($bytes);
            },
            initialWindowBytes: 8192,
            maxPayloadBytes: 4096,
        );

        $big = random_bytes(200_000);
        $inlineStream = $inlineClient->openStream();
        $inlineStream->write($big);
        $inlineStream->close();

        self::assertSame($big, $inlineReceived);
        self::assertSame(0, $inlineClient->activeStreamCount());
        self::assertSame(0, $inlineServer->activeStreamCount());
    }

    public function testMaxStreamCapRefusalRstCloseAllAndFlowViolation(): void
    {
        $clientSent = [];
        $serverSent = [];

        $serverAccepted = 0;
        $serverMux = new StreamMultiplexer(
            isClient: false,
            sendBytes: static function (string $bytes) use (&$serverSent): void {
                $serverSent[] = $bytes;
            },
            onStream: static function (MuxStream $_) use (&$serverAccepted): void {
                $serverAccepted++;
            },
            maxConcurrentStreams: 2,
            initialWindowBytes: 64,
        );

        $clientMux = new StreamMultiplexer(
            isClient: true,
            sendBytes: static function (string $bytes) use (&$clientSent): void {
                $clientSent[] = $bytes;
            },
            maxConcurrentStreams: 2,
            initialWindowBytes: 64,
        );

        $s1 = $clientMux->openStream();
        $s2 = $clientMux->openStream();
        self::assertSame(2, $clientMux->activeStreamCount());

        // Local max cap refusal
        self::assertThrowsRuntime(static function () use ($clientMux): void {
            $clientMux->openStream();
        }, 'Max concurrent streams');

        // Remote max cap refusal: server receives SYN 1, SYN 3, then forged SYN 5
        foreach ($clientSent as $wire) {
            $serverMux->feedBytes($wire);
        }
        self::assertSame(2, $serverAccepted);
        $serverSent = [];
        $serverMux->feedBytes(MuxFrame::syn(5)->encode());
        self::assertSame(2, $serverAccepted);
        self::assertCount(1, $serverSent);
        $rstFrame = MuxFrame::decodeSingle($serverSent[0]);
        self::assertSame(5, $rstFrame->streamId);
        self::assertTrue($rstFrame->hasFlag(MuxFrame::FLAG_RST));

        // Reset tears down queued bytes and frees slot
        $s1Reset = false;
        $s1->onReset(static function () use (&$s1Reset): void {
            $s1Reset = true;
        });
        $s1->write(str_repeat('Z', 128));
        self::assertSame(64, $s1->queuedBytes());
        $s1->reset();
        self::assertTrue($s1Reset);
        self::assertTrue($s1->isReset());
        self::assertSame(0, $s1->queuedBytes());
        self::assertSame(1, $clientMux->activeStreamCount());

        self::assertThrowsRuntime(static function () use ($s1): void {
            $s1->write('after-reset');
        }, 'reset');

        // Flow-control violation resets only offending stream
        $serverSent = [];
        $serverS2 = $serverMux->stream(3);
        self::assertNotNull($serverS2);
        $s2Violated = false;
        $serverS2->onReset(static function () use (&$s2Violated): void {
            $s2Violated = true;
        });
        $serverMux->feedBytes(MuxFrame::data(3, str_repeat('!', 65))->encode());
        self::assertTrue($s2Violated);
        self::assertSame(1, $serverMux->activeStreamCount());
        self::assertTrue(MuxFrame::decodeSingle($serverSent[0])->hasFlag(MuxFrame::FLAG_RST));

        // closeAll resets remaining active streams and closes multiplexer
        $s2Reset = false;
        $s2->onReset(static function () use (&$s2Reset): void {
            $s2Reset = true;
        });
        $clientMux->closeAll();
        self::assertTrue($clientMux->isClosed());
        self::assertTrue($s2Reset);
        self::assertSame(0, $clientMux->activeStreamCount());
    }

    public function testLateOnDataDrainsBufferedChunksAndReplenishesWindow(): void
    {
        $emitted = [];
        $serverMux = new StreamMultiplexer(
            isClient: false,
            sendBytes: static function (string $bytes) use (&$emitted): void {
                $emitted[] = $bytes;
            },
            initialWindowBytes: 128,
        );

        $serverMux->feedBytes(MuxFrame::syn(1)->encode() . MuxFrame::data(1, str_repeat('A', 100))->encode());
        $stream = $serverMux->stream(1);
        self::assertNotNull($stream);
        self::assertSame(28, $stream->recvWindow());
        self::assertSame([], $emitted);

        $collected = '';
        $stream->onData(static function (string $chunk) use (&$collected): void {
            $collected .= $chunk;
        });
        self::assertSame(str_repeat('A', 100), $collected);
        self::assertSame(128, $stream->recvWindow());
        self::assertCount(1, $emitted);
        $update = MuxFrame::decodeSingle($emitted[0]);
        self::assertTrue($update->hasFlag(MuxFrame::FLAG_WINDOW_UPDATE));
        self::assertSame(100, $update->lengthOrWindow);
    }

    private static function assertThrowsRuntime(callable $fn, string $needle): void
    {
        try {
            $fn();
        } catch (RuntimeException $e) {
            self::assertStringContainsString($needle, $e->getMessage());

            return;
        }

        self::fail("Expected RuntimeException containing '{$needle}'.");
    }
}
