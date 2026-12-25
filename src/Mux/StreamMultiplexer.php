<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Mux;

use InvalidArgumentException;
use RuntimeException;

/**
 * Multiplexes N concurrent bidirectional RMX1 streams over a single ordered byte channel.
 *
 * Clients allocate odd stream IDs (1, 3, 5, ...); servers allocate even stream IDs (2, 4, 6, ...).
 */
final class StreamMultiplexer
{
    public const int DEFAULT_MAX_CONCURRENT_STREAMS = 64;
    private const int MAX_STREAM_ID = 0xFFFF_FFFF;

    /** @var callable(string): void */
    private $sendBytes;

    /** @var list<callable(MuxStream): void> */
    private array $streamListeners = [];

    /** @var array<int, MuxStream> */
    private array $streams = [];

    private int $nextStreamId;
    private string $recvBuffer = '';
    private bool $closed = false;

    /**
     * @param callable(string): void $sendBytes
     * @param (callable(MuxStream): void)|null $onStream
     */
    public function __construct(
        private readonly bool $isClient,
        callable $sendBytes,
        ?callable $onStream = null,
        private readonly int $maxConcurrentStreams = self::DEFAULT_MAX_CONCURRENT_STREAMS,
        private readonly int $initialWindowBytes = MuxStream::DEFAULT_WINDOW_BYTES,
        private readonly int $maxPayloadBytes = MuxFrame::MAX_PAYLOAD_BYTES,
    ) {
        if ($maxConcurrentStreams <= 0) {
            throw new InvalidArgumentException("maxConcurrentStreams must be positive: {$maxConcurrentStreams}.");
        }
        if ($initialWindowBytes <= 0) {
            throw new InvalidArgumentException("initialWindowBytes must be positive: {$initialWindowBytes}.");
        }
        if ($maxPayloadBytes <= 0 || $maxPayloadBytes > MuxFrame::MAX_PAYLOAD_BYTES) {
            throw new InvalidArgumentException("Invalid maxPayloadBytes: {$maxPayloadBytes}.");
        }

        $this->sendBytes = $sendBytes;
        $this->nextStreamId = $isClient ? 1 : 2;
        if ($onStream !== null) {
            $this->streamListeners[] = $onStream;
        }
    }

    /**
     * @param callable(MuxStream): void $listener
     */
    public function onStream(callable $listener): void
    {
        $this->streamListeners[] = $listener;
    }

    public function openStream(): MuxStream
    {
        if ($this->closed) {
            throw new RuntimeException('Cannot open stream on a closed multiplexer.');
        }
        if (count($this->streams) >= $this->maxConcurrentStreams) {
            throw new RuntimeException("Max concurrent streams limit reached ({$this->maxConcurrentStreams}).");
        }
        if ($this->nextStreamId > self::MAX_STREAM_ID) {
            throw new RuntimeException('Stream ID space exhausted.');
        }

        $streamId = $this->nextStreamId;
        $this->nextStreamId += 2;

        $stream = $this->createStream($streamId);
        $this->streams[$streamId] = $stream;
        $this->emitFrame(MuxFrame::syn($streamId));

        return $stream;
    }

    public function feedBytes(string $chunk): void
    {
        if ($this->closed || $chunk === '') {
            return;
        }

        $this->recvBuffer .= $chunk;
        try {
            $frames = MuxFrame::drain($this->recvBuffer, $this->maxPayloadBytes);
        } catch (RuntimeException $e) {
            $this->recvBuffer = '';
            throw $e;
        }

        foreach ($frames as $frame) {
            if ($this->closed) {
                return;
            }
            $this->dispatchFrame($frame);
        }
    }

    public function activeStreamCount(): int
    {
        return count($this->streams);
    }

    public function stream(int $streamId): ?MuxStream
    {
        return $this->streams[$streamId] ?? null;
    }

    public function bufferedBytes(): int
    {
        return strlen($this->recvBuffer);
    }

    public function isClosed(): bool
    {
        return $this->closed;
    }

    public function closeAll(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        $this->recvBuffer = '';

        $active = array_values($this->streams);
        $this->streams = [];
        foreach ($active as $stream) {
            $stream->reset();
        }
    }

    private function dispatchFrame(MuxFrame $frame): void
    {
        $id = $frame->streamId;
        if ($id === 0) {
            throw new RuntimeException('Stream ID 0 is reserved in RMX1.');
        }

        if ($frame->hasFlag(MuxFrame::FLAG_SYN)) {
            $expectedRemoteOdd = !$this->isClient;
            $isOdd = ($id & 1) === 1;
            if ($isOdd !== $expectedRemoteOdd || isset($this->streams[$id])) {
                $this->emitFrame(MuxFrame::rst($id));

                return;
            }
            if (count($this->streams) >= $this->maxConcurrentStreams) {
                $this->emitFrame(MuxFrame::rst($id));

                return;
            }

            $stream = $this->createStream($id);
            $this->streams[$id] = $stream;
            foreach ($this->streamListeners as $listener) {
                $listener($stream);
            }

            if ($frame->hasFlag(MuxFrame::FLAG_DATA)) {
                $stream->receiveData($frame->payload);
            }
            if ($frame->hasFlag(MuxFrame::FLAG_FIN)) {
                $stream->receiveFin();
            }
            if ($frame->hasFlag(MuxFrame::FLAG_RST)) {
                $stream->receiveReset();
            }

            return;
        }

        $stream = $this->streams[$id] ?? null;
        if ($stream === null) {
            if ($frame->hasFlag(MuxFrame::FLAG_DATA)) {
                $this->emitFrame(MuxFrame::rst($id));
            }

            return;
        }

        if ($frame->hasFlag(MuxFrame::FLAG_WINDOW_UPDATE)) {
            $stream->grantWindow($frame->lengthOrWindow);
        }
        if ($frame->hasFlag(MuxFrame::FLAG_DATA)) {
            $stream->receiveData($frame->payload);
        }
        if ($frame->hasFlag(MuxFrame::FLAG_FIN)) {
            $stream->receiveFin();
        }
        if ($frame->hasFlag(MuxFrame::FLAG_RST)) {
            $stream->receiveReset();
        }
    }

    private function createStream(int $streamId): MuxStream
    {
        return new MuxStream(
            id: $streamId,
            emitFrame: function (MuxFrame $frame): void {
                $this->emitFrame($frame);
            },
            onComplete: function (int $completedId): void {
                unset($this->streams[$completedId]);
            },
            initialWindowBytes: $this->initialWindowBytes,
            maxPayloadBytes: $this->maxPayloadBytes,
        );
    }

    private function emitFrame(MuxFrame $frame): void
    {
        ($this->sendBytes)($frame->encode($this->maxPayloadBytes));
    }
}
