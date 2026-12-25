<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Mux;

use InvalidArgumentException;
use RuntimeException;

/**
 * Self-contained RMX1 binary frame codec for multiplexed bidirectional streams.
 *
 * Wire layout (13-byte fixed header + variable payload):
 *   4 bytes: ASCII magic "RMX1"
 *   4 bytes: big-endian uint32 streamId
 *   1 byte:  uint8 flags (SYN | DATA | WINDOW_UPDATE | FIN | RST)
 *   4 bytes: big-endian uint32 lengthOrWindow
 *   N bytes: payload (empty for WINDOW_UPDATE and non-DATA control frames)
 */
final class MuxFrame
{
    public const string MAGIC = 'RMX1';
    public const int HEADER_BYTES = 13;

    public const int FLAG_SYN = 0x01;
    public const int FLAG_DATA = 0x02;
    public const int FLAG_WINDOW_UPDATE = 0x04;
    public const int FLAG_FIN = 0x08;
    public const int FLAG_RST = 0x10;

    public const int MAX_PAYLOAD_BYTES = 1_048_576; // 1 MiB
    private const int MAX_UINT32 = 0xFFFF_FFFF;
    private const int KNOWN_FLAGS = self::FLAG_SYN
        | self::FLAG_DATA
        | self::FLAG_WINDOW_UPDATE
        | self::FLAG_FIN
        | self::FLAG_RST;

    public function __construct(
        public readonly int $streamId,
        public readonly int $flags,
        public readonly int $lengthOrWindow,
        public readonly string $payload = '',
    ) {
        if ($streamId < 0 || $streamId > self::MAX_UINT32) {
            throw new InvalidArgumentException("Mux stream ID out of uint32 range: {$streamId}.");
        }
        if ($flags <= 0 || ($flags & ~self::KNOWN_FLAGS) !== 0) {
            throw new InvalidArgumentException("Invalid mux frame flags: 0x" . dechex($flags) . '.');
        }
        if ($lengthOrWindow < 0 || $lengthOrWindow > self::MAX_UINT32) {
            throw new InvalidArgumentException("Mux lengthOrWindow out of uint32 range: {$lengthOrWindow}.");
        }

        if (($flags & self::FLAG_WINDOW_UPDATE) !== 0) {
            if ($flags !== self::FLAG_WINDOW_UPDATE) {
                throw new InvalidArgumentException('WINDOW_UPDATE cannot be combined with other mux flags.');
            }
            if ($lengthOrWindow === 0) {
                throw new InvalidArgumentException('WINDOW_UPDATE increment must be positive.');
            }
            if ($payload !== '') {
                throw new InvalidArgumentException('WINDOW_UPDATE frame must not carry a payload.');
            }

            return;
        }

        $payloadLen = strlen($payload);
        if ($payloadLen > self::MAX_PAYLOAD_BYTES) {
            throw new InvalidArgumentException("Mux payload exceeds max size ({$payloadLen} > " . self::MAX_PAYLOAD_BYTES . ').');
        }
        if ($payloadLen !== $lengthOrWindow) {
            throw new InvalidArgumentException("Mux lengthOrWindow ({$lengthOrWindow}) does not match payload length ({$payloadLen}).");
        }
        if ($payloadLen > 0 && ($flags & self::FLAG_DATA) === 0) {
            throw new InvalidArgumentException('Non-empty mux frame payload requires FLAG_DATA.');
        }
    }

    public static function syn(int $streamId): self
    {
        return new self($streamId, self::FLAG_SYN, 0);
    }

    public static function data(int $streamId, string $payload, bool $fin = false): self
    {
        $flags = self::FLAG_DATA | ($fin ? self::FLAG_FIN : 0);

        return new self($streamId, $flags, strlen($payload), $payload);
    }

    public static function windowUpdate(int $streamId, int $increment): self
    {
        return new self($streamId, self::FLAG_WINDOW_UPDATE, $increment);
    }

    public static function fin(int $streamId): self
    {
        return new self($streamId, self::FLAG_FIN, 0);
    }

    public static function rst(int $streamId): self
    {
        return new self($streamId, self::FLAG_RST, 0);
    }

    public function hasFlag(int $flag): bool
    {
        return ($this->flags & $flag) !== 0;
    }

    public function encode(int $maxPayloadBytes = self::MAX_PAYLOAD_BYTES): string
    {
        self::assertMaxPayloadBytes($maxPayloadBytes);
        $payloadLen = strlen($this->payload);
        if ($payloadLen > $maxPayloadBytes) {
            throw new InvalidArgumentException("Mux payload exceeds configured max size ({$payloadLen} > {$maxPayloadBytes}).");
        }

        return self::MAGIC . pack('NCN', $this->streamId, $this->flags, $this->lengthOrWindow) . $this->payload;
    }

    /**
     * Extract all complete RMX1 frames from $buffer, leaving any trailing partial frame bytes.
     *
     * @return list<self>
     */
    public static function drain(string &$buffer, int $maxPayloadBytes = self::MAX_PAYLOAD_BYTES): array
    {
        self::assertMaxPayloadBytes($maxPayloadBytes);

        $frames = [];
        $offset = 0;
        $total = strlen($buffer);

        while ($total - $offset >= self::HEADER_BYTES) {
            $magic = substr($buffer, $offset, 4);
            if ($magic !== self::MAGIC) {
                throw new RuntimeException('Invalid RMX1 frame magic.');
            }

            /** @var array{streamId: int, flags: int, lengthOrWindow: int} $hdr */
            $hdr = unpack('NstreamId/Cflags/NlengthOrWindow', substr($buffer, $offset + 4, 9));
            $streamId = $hdr['streamId'];
            $flags = $hdr['flags'];
            $lengthOrWindow = $hdr['lengthOrWindow'];

            if ($flags <= 0 || ($flags & ~self::KNOWN_FLAGS) !== 0) {
                throw new RuntimeException('Invalid RMX1 frame flags: 0x' . dechex($flags) . '.');
            }

            if (($flags & self::FLAG_WINDOW_UPDATE) !== 0) {
                if ($flags !== self::FLAG_WINDOW_UPDATE) {
                    throw new RuntimeException('RMX1 WINDOW_UPDATE cannot be combined with other flags.');
                }
                if ($lengthOrWindow <= 0) {
                    throw new RuntimeException('RMX1 WINDOW_UPDATE increment must be positive.');
                }
                $frames[] = new self($streamId, $flags, $lengthOrWindow);
                $offset += self::HEADER_BYTES;
                continue;
            }

            if ($lengthOrWindow > $maxPayloadBytes) {
                throw new RuntimeException("RMX1 payload length out of bounds: {$lengthOrWindow}.");
            }
            if ($lengthOrWindow > 0 && ($flags & self::FLAG_DATA) === 0) {
                throw new RuntimeException('RMX1 non-empty payload requires FLAG_DATA.');
            }

            $frameSize = self::HEADER_BYTES + $lengthOrWindow;
            if ($total - $offset < $frameSize) {
                break;
            }

            $payload = $lengthOrWindow > 0
                ? substr($buffer, $offset + self::HEADER_BYTES, $lengthOrWindow)
                : '';
            $frames[] = new self($streamId, $flags, $lengthOrWindow, $payload);
            $offset += $frameSize;
        }

        if ($offset > 0) {
            $buffer = substr($buffer, $offset);
        }

        return $frames;
    }

    public static function decodeSingle(string $bytes, int $maxPayloadBytes = self::MAX_PAYLOAD_BYTES): self
    {
        $buffer = $bytes;
        $frames = self::drain($buffer, $maxPayloadBytes);
        if (count($frames) !== 1 || $buffer !== '') {
            throw new RuntimeException('Expected exactly one complete RMX1 frame.');
        }

        return $frames[0];
    }

    private static function assertMaxPayloadBytes(int $maxPayloadBytes): void
    {
        if ($maxPayloadBytes < 0 || $maxPayloadBytes > self::MAX_PAYLOAD_BYTES) {
            throw new InvalidArgumentException("Invalid maxPayloadBytes: {$maxPayloadBytes}.");
        }
    }
}
