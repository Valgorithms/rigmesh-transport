<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport\Wan;

use InvalidArgumentException;
use Stringable;

/**
 * Canonical IPv4, bracketed IPv6, and hostname endpoint parser/validator/formatter.
 *
 * Rejects scheme prefixes, control characters, ambiguous bare IPv6 literals, and invalid ports.
 */
final class EndpointAddress implements Stringable
{
    public const string FAMILY_IPV4 = 'ipv4';
    public const string FAMILY_IPV6 = 'ipv6';
    public const string FAMILY_HOSTNAME = 'hostname';

    /**
     * @param 'ipv4'|'ipv6'|'hostname' $family
     */
    private function __construct(
        public readonly string $host,
        public readonly int $port,
        private readonly string $family,
        private readonly ?string $packedIp,
    ) {
    }

    public static function parse(string $raw, bool $allowPortZero = false): self
    {
        if ($raw === '' || preg_match('/[\x00-\x1F\x7F]/', $raw) === 1) {
            throw new InvalidArgumentException('Endpoint address must be non-empty and free of control characters.');
        }
        if (str_contains($raw, '://')) {
            throw new InvalidArgumentException('Endpoint address must not include a scheme prefix.');
        }
        if (preg_match('/\s/', $raw) === 1) {
            throw new InvalidArgumentException('Endpoint address must not contain whitespace.');
        }

        if (str_starts_with($raw, '[')) {
            $closeBracket = strpos($raw, ']');
            if ($closeBracket === false || !isset($raw[$closeBracket + 1]) || $raw[$closeBracket + 1] !== ':') {
                throw new InvalidArgumentException('Bracketed IPv6 endpoint must use [ipv6]:port syntax.');
            }
            $host = substr($raw, 1, $closeBracket - 1);
            $portStr = substr($raw, $closeBracket + 2);
            if ($host === '' || str_contains($host, '[') || str_contains($host, ']')) {
                throw new InvalidArgumentException('Invalid bracketed IPv6 literal.');
            }
            $port = self::parsePort($portStr, $allowPortZero);

            return self::buildIpv6($host, $port);
        }

        $colonCount = substr_count($raw, ':');
        if ($colonCount === 0) {
            throw new InvalidArgumentException('Endpoint address must include a port.');
        }
        if ($colonCount > 1) {
            throw new InvalidArgumentException('Unbracketed IPv6 endpoint is ambiguous; use [ipv6]:port syntax.');
        }

        $pos = strpos($raw, ':');
        if ($pos === false || $pos === 0) {
            throw new InvalidArgumentException('Endpoint host must not be empty.');
        }
        $host = substr($raw, 0, $pos);
        $portStr = substr($raw, $pos + 1);
        $port = self::parsePort($portStr, $allowPortZero);

        return self::fromHostPort($host, $port, $allowPortZero);
    }

    public static function fromHostPort(string $host, int $port, bool $allowPortZero = false): self
    {
        if ($host === '' || preg_match('/[\x00-\x1F\x7F\s]/', $host) === 1) {
            throw new InvalidArgumentException('Endpoint host must be non-empty and free of control characters or whitespace.');
        }
        if (str_contains($host, '://') || str_contains($host, '[') || str_contains($host, ']')) {
            throw new InvalidArgumentException('Invalid characters in endpoint host.');
        }
        $minPort = $allowPortZero ? 0 : 1;
        if ($port < $minPort || $port > 65535) {
            throw new InvalidArgumentException("Endpoint port out of range ({$minPort}-65535): {$port}.");
        }

        if (str_contains($host, ':')) {
            return self::buildIpv6($host, $port);
        }

        $packedV4 = @inet_pton($host);
        if (is_string($packedV4) && strlen($packedV4) === 4) {
            $canonical = inet_ntop($packedV4);
            if (!is_string($canonical)) {
                throw new InvalidArgumentException('Failed to normalize IPv4 address.');
            }

            return new self($canonical, $port, self::FAMILY_IPV4, $packedV4);
        }

        // Reject malformed all-numeric dotted quads instead of accepting them as hostnames.
        if (preg_match('/^[0-9.]+$/', $host) === 1) {
            throw new InvalidArgumentException('Invalid IPv4 address.');
        }

        if (!self::isValidHostname($host)) {
            throw new InvalidArgumentException('Invalid endpoint hostname.');
        }

        return new self(strtolower($host), $port, self::FAMILY_HOSTNAME, null);
    }

    /**
     * @return 'ipv4'|'ipv6'|'hostname'
     */
    public function family(): string
    {
        return $this->family;
    }

    public function isLoopback(): bool
    {
        if ($this->family === self::FAMILY_IPV4 && $this->packedIp !== null) {
            return ord($this->packedIp[0]) === 127;
        }
        if ($this->family === self::FAMILY_IPV6 && $this->packedIp !== null) {
            $v6Loopback = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
            $v4MappedLoopbackPrefix = "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\x7f";

            return $this->packedIp === $v6Loopback || str_starts_with($this->packedIp, $v4MappedLoopbackPrefix);
        }

        return $this->host === 'localhost' || str_ends_with($this->host, '.localhost');
    }

    public function format(): string
    {
        if ($this->family === self::FAMILY_IPV6) {
            return "[{$this->host}]:{$this->port}";
        }

        return "{$this->host}:{$this->port}";
    }

    public function equals(self $other): bool
    {
        return $this->family === $other->family
            && $this->host === $other->host
            && $this->port === $other->port;
    }

    public function __toString(): string
    {
        return $this->format();
    }

    private static function buildIpv6(string $host, int $port): self
    {
        if (str_contains($host, '%')) {
            throw new InvalidArgumentException('IPv6 zone identifiers are not supported in canonical endpoints.');
        }
        $packedV6 = @inet_pton($host);
        if (!is_string($packedV6) || strlen($packedV6) !== 16) {
            throw new InvalidArgumentException('Invalid IPv6 address.');
        }
        $canonical = inet_ntop($packedV6);
        if (!is_string($canonical)) {
            throw new InvalidArgumentException('Failed to normalize IPv6 address.');
        }

        return new self(strtolower($canonical), $port, self::FAMILY_IPV6, $packedV6);
    }

    private static function parsePort(string $portStr, bool $allowPortZero): int
    {
        if ($portStr === '' || ctype_digit($portStr) === false) {
            throw new InvalidArgumentException('Endpoint port must be an unsigned decimal integer.');
        }
        if (strlen($portStr) > 5) {
            throw new InvalidArgumentException('Endpoint port out of range.');
        }
        $port = (int) $portStr;
        $minPort = $allowPortZero ? 0 : 1;
        if ($port < $minPort || $port > 65535) {
            throw new InvalidArgumentException("Endpoint port out of range ({$minPort}-65535): {$port}.");
        }

        return $port;
    }

    private static function isValidHostname(string $host): bool
    {
        if (strlen($host) > 253 || str_starts_with($host, '.') || str_ends_with($host, '.')) {
            return false;
        }
        $labels = explode('.', $host);
        foreach ($labels as $label) {
            if ($label === '' || strlen($label) > 63) {
                return false;
            }
            if (preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/', $label) !== 1) {
                return false;
            }
        }

        return true;
    }
}
