<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Mux;

use InvalidArgumentException;
use RuntimeException;

/**
 * Single bidirectional multiplexed stream with credit-based send/receive flow control
 * and an outbound backpressure queue.
 */
final class MuxStream
{
    public const int DEFAULT_WINDOW_BYTES = 65_536;
    private const int MAX_WINDOW_BYTES = 0xFFFF_FFFF;

    private int $sendWindow;
    private int $recvWindow;
    private readonly int $windowUpdateThreshold;
    private int $consumedSinceUpdate = 0;

    private string $sendQueue = '';
    private int $sendOffset = 0;
    private bool $flushing = false;

    /** @var list<string> */
    private array $unconsumedRecv = [];

    private bool $localClosed = false;
    private bool $remoteClosed = false;
    private bool $finPending = false;
    private bool $reset = false;
    private bool $closeNotified = false;
    private bool $resetNotified = false;

    /** @var list<callable(string): void> */
    private array $dataListeners = [];

    /** @var list<callable(): void> */
    private array $closeListeners = [];

    /** @var list<callable(): void> */
    private array $resetListeners = [];

    /** @var callable(MuxFrame): void */
    private $emitFrame;

    /** @var callable(int): void */
    private $onComplete;

    /**
     * @param callable(MuxFrame): void $emitFrame
     * @param callable(int): void $onComplete invoked once when both halves close or on RST
     */
    public function __construct(
        public readonly int $id,
        callable $emitFrame,
        callable $onComplete,
        public readonly int $initialWindowBytes = self::DEFAULT_WINDOW_BYTES,
        private readonly int $maxPayloadBytes = MuxFrame::MAX_PAYLOAD_BYTES,
    ) {
        if ($id <= 0 || $id > self::MAX_WINDOW_BYTES) {
            throw new InvalidArgumentException("Invalid stream ID: {$id}.");
        }
        if ($initialWindowBytes <= 0 || $initialWindowBytes > self::MAX_WINDOW_BYTES) {
            throw new InvalidArgumentException("Initial stream window must be between 1 and " . self::MAX_WINDOW_BYTES . '.');
        }
        if ($maxPayloadBytes <= 0 || $maxPayloadBytes > MuxFrame::MAX_PAYLOAD_BYTES) {
            throw new InvalidArgumentException("Invalid maxPayloadBytes: {$maxPayloadBytes}.");
        }

        $this->emitFrame = $emitFrame;
        $this->onComplete = $onComplete;
        $this->sendWindow = $initialWindowBytes;
        $this->recvWindow = $initialWindowBytes;
        $this->windowUpdateThreshold = max(1, intdiv($initialWindowBytes, 2));
    }

    public function sendWindow(): int
    {
        return $this->sendWindow;
    }

    public function recvWindow(): int
    {
        return $this->recvWindow;
    }

    public function queuedBytes(): int
    {
        return strlen($this->sendQueue) - $this->sendOffset;
    }

    public function isBackpressured(): bool
    {
        return $this->queuedBytes() > 0 && $this->sendWindow === 0;
    }

    public function isLocalClosed(): bool
    {
        return $this->localClosed;
    }

    public function isRemoteClosed(): bool
    {
        return $this->remoteClosed;
    }

    public function isReset(): bool
    {
        return $this->reset;
    }

    public function isClosed(): bool
    {
        return $this->reset || ($this->localClosed && $this->remoteClosed);
    }

    /**
     * Queue outbound bytes on this stream, sending immediately up to available send credit
     * and buffering the remainder until WINDOW_UPDATE credits arrive.
     */
    public function write(string $data): int
    {
        if ($this->reset) {
            throw new RuntimeException("Stream {$this->id} has been reset.");
        }
        if ($this->localClosed) {
            throw new RuntimeException("Stream {$this->id} is closed for writing.");
        }
        if ($data === '') {
            return 0;
        }

        $this->sendQueue .= $data;
        $this->flushSendQueue();

        return strlen($data);
    }

    /**
     * @param callable(string): void $listener
     */
    public function onData(callable $listener): void
    {
        $this->dataListeners[] = $listener;

        if ($this->unconsumedRecv !== [] && !$this->reset) {
            $pending = $this->unconsumedRecv;
            $this->unconsumedRecv = [];
            foreach ($pending as $chunk) {
                $this->deliverAndReplenish($chunk);
                if ($this->reset) {
                    break;
                }
            }
        }
    }

    /**
     * @param callable(): void $listener
     */
    public function onClose(callable $listener): void
    {
        $this->closeListeners[] = $listener;
        if ($this->remoteClosed && !$this->reset && !$this->closeNotified) {
            $this->notifyClose();
        }
    }

    /**
     * @param callable(): void $listener
     */
    public function onReset(callable $listener): void
    {
        $this->resetListeners[] = $listener;
    }

    /**
     * Half-close the local write side, emitting FIN after any queued backpressure bytes flush.
     */
    public function close(): void
    {
        if ($this->reset || $this->localClosed) {
            return;
        }
        $this->localClosed = true;
        $this->finPending = true;
        $this->flushSendQueue();
    }

    /**
     * Immediately abort the stream, dropping queued bytes and emitting RST.
     */
    public function reset(): void
    {
        if ($this->reset) {
            return;
        }
        $this->terminateWithReset(sendFrame: true);
    }

    /**
     * Credit the outbound send window and flush any backpressured bytes.
     */
    public function grantWindow(int $bytes): void
    {
        if ($bytes <= 0) {
            throw new InvalidArgumentException("Window grant must be positive: {$bytes}.");
        }
        if ($this->reset || ($this->localClosed && !$this->finPending)) {
            return;
        }
        if ($bytes > self::MAX_WINDOW_BYTES - $this->sendWindow) {
            $this->terminateWithReset(sendFrame: true);

            return;
        }

        $this->sendWindow += $bytes;
        $this->flushSendQueue();
    }

    /**
     * @internal Called by StreamMultiplexer when a DATA frame arrives for this stream.
     */
    public function receiveData(string $payload): void
    {
        if ($this->reset || $this->remoteClosed) {
            return;
        }
        $len = strlen($payload);
        if ($len === 0) {
            return;
        }
        if ($len > $this->recvWindow) {
            // Peer violated credit-based flow control.
            $this->terminateWithReset(sendFrame: true);

            return;
        }

        $this->recvWindow -= $len;
        if ($this->dataListeners === []) {
            $this->unconsumedRecv[] = $payload;

            return;
        }

        $this->deliverAndReplenish($payload);
    }

    /**
     * @internal Called by StreamMultiplexer when a FIN frame arrives for this stream.
     */
    public function receiveFin(): void
    {
        if ($this->reset || $this->remoteClosed) {
            return;
        }
        $this->remoteClosed = true;
        $this->notifyClose();
        $this->maybeComplete();
    }

    /**
     * @internal Called by StreamMultiplexer when a RST frame arrives for this stream.
     */
    public function receiveReset(): void
    {
        if ($this->reset) {
            return;
        }
        $this->terminateWithReset(sendFrame: false);
    }

    private function deliverAndReplenish(string $payload): void
    {
        $len = strlen($payload);
        foreach ($this->dataListeners as $listener) {
            $listener($payload);
            if ($this->reset) {
                return;
            }
        }

        if ($this->remoteClosed || $this->reset) {
            return;
        }

        $this->consumedSinceUpdate += $len;
        if ($this->consumedSinceUpdate >= $this->windowUpdateThreshold) {
            $increment = $this->consumedSinceUpdate;
            $this->consumedSinceUpdate = 0;
            $this->recvWindow += $increment;
            ($this->emitFrame)(MuxFrame::windowUpdate($this->id, $increment));
        }
    }

    private function flushSendQueue(): void
    {
        // Guard against synchronous re-entrancy when emitFrame delivers WINDOW_UPDATE inline.
        if ($this->flushing) {
            return;
        }

        $this->flushing = true;
        try {
            while (!$this->reset && $this->sendWindow > 0 && $this->sendOffset < strlen($this->sendQueue)) {
                $remaining = strlen($this->sendQueue) - $this->sendOffset;
                $chunkLen = min($remaining, $this->sendWindow, $this->maxPayloadBytes);
                $chunk = substr($this->sendQueue, $this->sendOffset, $chunkLen);
                $this->sendOffset += $chunkLen;
                $this->sendWindow -= $chunkLen;
                if ($this->sendOffset >= strlen($this->sendQueue)) {
                    $this->sendQueue = '';
                    $this->sendOffset = 0;
                }
                ($this->emitFrame)(MuxFrame::data($this->id, $chunk));
            }

            if ($this->finPending && !$this->reset && $this->sendQueue === '') {
                $this->finPending = false;
                ($this->emitFrame)(MuxFrame::fin($this->id));
                $this->maybeComplete();
            }
        } finally {
            $this->flushing = false;
        }
    }

    private function terminateWithReset(bool $sendFrame): void
    {
        $this->reset = true;
        $this->localClosed = true;
        $this->remoteClosed = true;
        $this->finPending = false;
        $this->sendQueue = '';
        $this->sendOffset = 0;
        $this->unconsumedRecv = [];
        $this->consumedSinceUpdate = 0;

        if ($sendFrame) {
            ($this->emitFrame)(MuxFrame::rst($this->id));
        }

        if (!$this->resetNotified) {
            $this->resetNotified = true;
            foreach ($this->resetListeners as $listener) {
                $listener();
            }
        }

        ($this->onComplete)($this->id);
    }

    private function notifyClose(): void
    {
        if ($this->closeNotified) {
            return;
        }
        $this->closeNotified = true;
        foreach ($this->closeListeners as $listener) {
            $listener();
        }
    }

    private function maybeComplete(): void
    {
        if ($this->localClosed && $this->remoteClosed) {
            ($this->onComplete)($this->id);
        }
    }
}
