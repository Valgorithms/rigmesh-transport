<?php

declare(strict_types=1);

namespace Valgorithms\Rigmesh\Transport;

use React\Promise\PromiseInterface;
use RuntimeException;
use Valgorithms\Rigmesh\Protocol\Enum\OsEnvironment;
use Valgorithms\Rigmesh\Protocol\Enum\Provenance;
use Valgorithms\Rigmesh\Protocol\Framing\Frame;

use function React\Promise\reject;

/**
 * Pluggable Bluetooth PAN / RFCOMM transport wrapper with explicit OS capability reporting.
 * For example, WSL2 typically lacks /sys/class/bluetooth and reports unavailable cleanly.
 */
final class BluetoothTransport implements TransportInterface
{
    /** @var (callable(Frame): (Frame|PromiseInterface<Frame>))|null */
    private $channel;

    /**
     * @param (callable(Frame): (Frame|PromiseInterface<Frame>))|null $channel
     */
    public function __construct(
        ?callable $channel = null,
        private readonly bool $available = false,
        private readonly string $profileLabel = 'BT-PAN',
        private readonly float $linkSpeedMbps = 2.1,
        private readonly OsEnvironment $osEnv = OsEnvironment::Unknown,
        private readonly Provenance $provenance = Provenance::Untested,
    ) {
        $this->channel = $channel;
    }

    public static function isSupportedOnHost(OsEnvironment $osEnv, ?bool $sysfsBluetoothExists = null): bool
    {
        if ($osEnv === OsEnvironment::Wsl2) {
            return $sysfsBluetoothExists ?? is_dir('/sys/class/bluetooth');
        }
        if ($osEnv === OsEnvironment::LinuxNative) {
            return $sysfsBluetoothExists ?? is_dir('/sys/class/bluetooth');
        }

        return $osEnv === OsEnvironment::Windows || $osEnv === OsEnvironment::MacOs;
    }

    public function isAvailable(): bool
    {
        return $this->available && $this->channel !== null;
    }

    public function name(): string
    {
        return 'bluetooth';
    }

    public function linkInfo(): LinkInfo
    {
        return new LinkInfo(
            kind: 'bluetooth',
            linkSpeedMbps: $this->available ? $this->linkSpeedMbps : null,
            phyStandard: $this->profileLabel,
            provenance: $this->available ? $this->provenance : Provenance::Untested,
            osEnv: $this->osEnv,
            label: $this->available ? 'bluetooth-available' : 'bluetooth-unavailable',
        );
    }

    public function sendFrame(Frame $frame): PromiseInterface
    {
        if (!$this->isAvailable() || $this->channel === null) {
            return reject(new RuntimeException('Bluetooth transport is not available on this host.'));
        }

        return FrameExchange::invoke($this->channel, $frame);
    }

    public function close(): void
    {
        $this->channel = null;
    }
}
