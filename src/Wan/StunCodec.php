<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use InvalidArgumentException;
use RuntimeException;

/**
 * Minimal RFC 5389 STUN Binding Request/Response codec supporting XOR-MAPPED-ADDRESS (0x0020)
 * and MAPPED-ADDRESS (0x0001) fallback for IPv4 and IPv6.
 */
final class StunCodec
{
    public const int MAGIC_COOKIE = 0x2112A442;
    public const int TYPE_BINDING_REQUEST = 0x0001;
    public const int TYPE_BINDING_RESPONSE = 0x0101;
    public const int ATTR_MAPPED_ADDRESS = 0x0001;
    public const int ATTR_XOR_MAPPED_ADDRESS = 0x0020;

    public static function encodeBindingRequest(?string $transactionId = null): string
    {
        $txId = $transactionId ?? random_bytes(12);
        if (strlen($txId) !== 12) {
            throw new InvalidArgumentException('STUN transaction ID must be exactly 12 bytes.');
        }

        return pack('nnN', self::TYPE_BINDING_REQUEST, 0, self::MAGIC_COOKIE) . $txId;
    }

    public static function encodeBindingResponse(
        string $transactionId,
        string $address,
        int $port,
        bool $useXor = true,
    ): string {
        if (strlen($transactionId) !== 12) {
            throw new InvalidArgumentException('STUN transaction ID must be exactly 12 bytes.');
        }
        if ($port < 0 || $port > 65535) {
            throw new InvalidArgumentException("Invalid STUN port: {$port}");
        }

        $packedIp = @inet_pton($address);
        if (!is_string($packedIp)) {
            throw new InvalidArgumentException("Invalid STUN IP address: {$address}");
        }

        $addrLen = strlen($packedIp);
        if ($addrLen === 4) {
            $family = 0x01;
            $mask = pack('N', self::MAGIC_COOKIE);
        } elseif ($addrLen === 16) {
            $family = 0x02;
            $mask = pack('N', self::MAGIC_COOKIE) . $transactionId;
        } else {
            throw new InvalidArgumentException('Unsupported address length for STUN response.');
        }

        if ($useXor) {
            $attrType = self::ATTR_XOR_MAPPED_ADDRESS;
            $encodedPort = $port ^ (self::MAGIC_COOKIE >> 16);
            $encodedAddr = $packedIp ^ $mask;
        } else {
            $attrType = self::ATTR_MAPPED_ADDRESS;
            $encodedPort = $port;
            $encodedAddr = $packedIp;
        }

        $attrValue = pack('CCn', 0, $family, $encodedPort) . $encodedAddr;
        $attr = pack('nn', $attrType, strlen($attrValue)) . $attrValue;
        $pad = (4 - (strlen($attrValue) % 4)) % 4;
        if ($pad > 0) {
            $attr .= str_repeat("\x00", $pad);
        }

        return pack('nnN', self::TYPE_BINDING_RESPONSE, strlen($attr), self::MAGIC_COOKIE) . $transactionId . $attr;
    }

    public static function isBindingRequest(string $packet): bool
    {
        if (strlen($packet) < 20) {
            return false;
        }
        /** @var array{type: int, len: int, magic: int} $hdr */
        $hdr = unpack('ntype/nlen/Nmagic', substr($packet, 0, 8));

        return $hdr['type'] === self::TYPE_BINDING_REQUEST && $hdr['magic'] === self::MAGIC_COOKIE;
    }

    /**
     * @return array{type: int, transaction_id: string, mapped_address: ?string, mapped_port: ?int, is_xor: bool}
     */
    public static function decode(string $packet): array
    {
        if (strlen($packet) < 20) {
            throw new RuntimeException('STUN packet shorter than 20-byte header.');
        }
        /** @var array{type: int, len: int, magic: int} $hdr */
        $hdr = unpack('ntype/nlen/Nmagic', substr($packet, 0, 8));
        if ($hdr['magic'] !== self::MAGIC_COOKIE) {
            throw new RuntimeException('Invalid STUN magic cookie.');
        }
        if (strlen($packet) < 20 + $hdr['len']) {
            throw new RuntimeException('Truncated STUN packet payload.');
        }

        $txId = substr($packet, 8, 12);
        $offset = 20;
        $end = 20 + $hdr['len'];

        $xorAddr = null;
        $xorPort = null;
        $plainAddr = null;
        $plainPort = null;

        while ($offset + 4 <= $end) {
            /** @var array{type: int, len: int} $attr */
            $attr = unpack('ntype/nlen', substr($packet, $offset, 4));
            $offset += 4;
            if ($offset + $attr['len'] > $end) {
                throw new RuntimeException('Truncated STUN attribute.');
            }
            $value = substr($packet, $offset, $attr['len']);
            $paddedLen = $attr['len'] + ((4 - ($attr['len'] % 4)) % 4);
            $offset += $paddedLen;

            if ($attr['type'] === self::ATTR_XOR_MAPPED_ADDRESS || $attr['type'] === self::ATTR_MAPPED_ADDRESS) {
                $isXor = $attr['type'] === self::ATTR_XOR_MAPPED_ADDRESS;
                $parsed = self::decodeAddressAttribute($value, $txId, $isXor);
                if ($parsed !== null) {
                    if ($isXor) {
                        [$xorAddr, $xorPort] = $parsed;
                    } elseif ($plainAddr === null) {
                        [$plainAddr, $plainPort] = $parsed;
                    }
                }
            }
        }

        if ($xorAddr !== null && $xorPort !== null) {
            return [
                'type' => $hdr['type'],
                'transaction_id' => $txId,
                'mapped_address' => $xorAddr,
                'mapped_port' => $xorPort,
                'is_xor' => true,
            ];
        }

        return [
            'type' => $hdr['type'],
            'transaction_id' => $txId,
            'mapped_address' => $plainAddr,
            'mapped_port' => $plainPort,
            'is_xor' => false,
        ];
    }

    /**
     * @return array{0: string, 1: int}|null
     */
    private static function decodeAddressAttribute(string $value, string $txId, bool $isXor): ?array
    {
        if (strlen($value) < 8) {
            return null;
        }
        /** @var array{reserved: int, family: int, port: int} $parts */
        $parts = unpack('Creserved/Cfamily/nport', substr($value, 0, 4));
        $rawAddr = substr($value, 4);

        if ($parts['family'] === 0x01 && strlen($rawAddr) === 4) {
            $port = $isXor ? ($parts['port'] ^ (self::MAGIC_COOKIE >> 16)) : $parts['port'];
            $addrBytes = $isXor ? ($rawAddr ^ pack('N', self::MAGIC_COOKIE)) : $rawAddr;
        } elseif ($parts['family'] === 0x02 && strlen($rawAddr) === 16) {
            $port = $isXor ? ($parts['port'] ^ (self::MAGIC_COOKIE >> 16)) : $parts['port'];
            $addrBytes = $isXor ? ($rawAddr ^ (pack('N', self::MAGIC_COOKIE) . $txId)) : $rawAddr;
        } else {
            return null;
        }

        $ip = @inet_ntop($addrBytes);
        if (!is_string($ip)) {
            return null;
        }

        return [$ip, $port];
    }

    /**
     * Split a "host:port" or "[ipv6]:port" UDP peer address string into [host, port].
     *
     * @return array{0: string, 1: int}
     */
    public static function splitHostPort(string $address): array
    {
        $normalized = preg_replace('#^udp://#i', '', trim($address)) ?? trim($address);
        if (str_starts_with($normalized, '[')) {
            $end = strpos($normalized, ']');
            if ($end === false || !isset($normalized[$end + 1]) || $normalized[$end + 1] !== ':') {
                throw new InvalidArgumentException("Invalid IPv6 endpoint: {$address}");
            }

            return [substr($normalized, 1, $end - 1), (int) substr($normalized, $end + 2)];
        }
        $pos = strrpos($normalized, ':');
        if ($pos === false) {
            throw new InvalidArgumentException("Invalid endpoint (missing port): {$address}");
        }

        return [substr($normalized, 0, $pos), (int) substr($normalized, $pos + 1)];
    }

    public static function normalizeEndpoint(string $address): string
    {
        [$host, $port] = self::splitHostPort($address);
        if (str_contains($host, ':')) {
            return "[{$host}]:{$port}";
        }

        return "{$host}:{$port}";
    }
}
